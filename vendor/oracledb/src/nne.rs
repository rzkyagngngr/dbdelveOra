// dbdelve patch: Native Network Encryption, which upstream does not have yet.
// A server whose sqlnet.ora requires encryption refuses the connection before
// authentication with no error of its own; this module performs the advanced
// negotiation (ANO) that establishes a session key by Diffie-Hellman and
// carries the wire encrypted after it. The spelling follows the one the Go
// driver documents working (sijms/go-ora v3, advanced_nego), since the wire
// itself is undocumented. Data integrity rides the same negotiation: a
// keyed hash of every payload, appended before encryption, keyed by a custom
// AES-CBC derivation off the same Diffie-Hellman exchange.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use num_bigint::BigUint;
use rand::RngExt;

use crate::error::Error;

pub(crate) const ANO_VERSION: u32 = 0x0B200200;

// Service types in the ANO exchange.
const SERVICE_AUTH: u16 = 1;
const SERVICE_ENCRYPTION: u16 = 2;
const SERVICE_INTEGRITY: u16 = 3;
const SERVICE_SUPERVISOR: u16 = 4;

// Encryption algorithms, by their wire id. Only AES is offered: RC4 and DES
// are weak enough that offering them would be its own problem, and every
// server that accepts any of the modern set accepts AES.
const ENC_AES128: u8 = 15;
const ENC_AES192: u8 = 16;
const ENC_AES256: u8 = 17;
const ENC_NONE: u8 = 0;


type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

/// The cipher the negotiation settled on, carried per direction because the
/// wire encrypts each packet's payload.
pub(crate) struct NneCipher {
    key: Vec<u8>,
    iv: Vec<u8>,
}

impl NneCipher {
    /// Encrypts a payload: zero padding to the block size, then the padding
    /// count plus one as a trailing byte, which is Oracle's own framing.
    pub(crate) fn encrypt(&self, input: &[u8]) -> Vec<u8> {
        if self.key.is_empty() {
            return input.to_vec();
        }
        let padding = (16 - (input.len() % 16)) % 16;
        let mut padded = input.to_vec();
        padded.extend(std::iter::repeat(0u8).take(padding));
        let mut output = vec![0u8; padded.len()];
        let enc = Aes256CbcEnc::new_from_slices(&self.key, &self.iv16())
            .expect("key and iv sizes are fixed at activation");
        enc.encrypt_padded_b2b::<aes::cipher::block_padding::NoPadding>(
            &padded, &mut output,
        )
        .expect("sizes match by construction");
        output.push((padding + 1) as u8);
        // The frame ends with the folding key, zero while no key folding is
        // negotiated, which the server's reading expects after the count.
        output.push(0);
        output
    }

    /// Decrypts a payload framed the way `encrypt` writes it.
    pub(crate) fn decrypt(&self, input: &[u8]) -> Result<Vec<u8>, Error> {
        if self.key.is_empty() {
            return Ok(input.to_vec());
        }
        if input.is_empty() {
            return Ok(Vec::new());
        }
        if input.len() < 2 {
            return Err(Error::not_implemented(
                "a corrupted encrypted frame from the server".to_string(),
            ));
        }
        // The trailing bytes are the folding key, then the padding count.
        let (body, tail) = input.split_at(input.len() - 2);
        let padding = tail[0] as usize;
        if padding == 0 || padding > 16 || body.len() % 16 != 0 {
            return Err(Error::not_implemented(
                "a corrupted encrypted frame from the server".to_string(),
            ));
        }
        let mut output = vec![0u8; body.len()];
        let dec = Aes256CbcDec::new_from_slices(&self.key, &self.iv16())
            .expect("key and iv sizes are fixed at activation");
        dec.decrypt_padded_b2b::<aes::cipher::block_padding::NoPadding>(
            body, &mut output,
        )
        .expect("sizes match by construction");
        // The count byte numbers the padding as its zeros plus one, so what
        // comes off is one less than it reads: stripping the count itself
        // would eat the plaintext's last byte, which misaligns the integrity
        // hash and every frame boundary after it.
        output.truncate(body.len() - (padding - 1));
        Ok(output)
    }

    fn iv16(&self) -> [u8; 16] {
        let mut iv = [0u8; 16];
        let copy = self.iv.len().min(16);
        iv[..copy].copy_from_slice(&self.iv[..copy]);
        iv
    }
}

/// The keyed integrity hash of the SHA-2 family (wire ids 4, 5 and 6). The
/// key schedule is Oracle's own: a first AES-CBC pass over zeroes keyed by the
/// session key's head, whose output keys two more CBC chains, one per
/// direction, which then run as keystream generators rather than ciphers --
/// every packet's hash covers the payload concatenated with the chain's
/// current output, so both sides must compute them in the same order.
pub(crate) struct NneHash {
    keygen_key: [u8; 16],
    keygen_chain: [u8; 16],
    buffer: [u8; 32],
    enc_key: [u8; 16],
    dec_key: [u8; 16],
    enc_iv: [u8; 16],
    dec_iv: [u8; 16],
    enc_state: Vec<u8>,
    dec_state: Vec<u8>,
    kind: NneHashKind,
}

#[derive(Clone, Copy)]
pub(crate) enum NneHashKind {
    Sha256,
    Sha384,
    Sha512,
}

impl NneHashKind {
    fn size(self) -> usize {
        match self {
            NneHashKind::Sha256 => 32,
            NneHashKind::Sha384 => 48,
            NneHashKind::Sha512 => 64,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            NneHashKind::Sha256 => sha2::Sha256::digest(data).to_vec(),
            NneHashKind::Sha384 => sha2::Sha384::digest(data).to_vec(),
            NneHashKind::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }
}

impl NneHash {
    /// Keys both chains off the session key and the exchange's iv, the way
    /// the reference drivers spell it: `key[:5] + 0xff` zero-padded into an
    /// AES-128 key, one CBC pass over 32 zero bytes with the exchange iv,
    /// whose halves become the key and iv of both chains, byte five then
    /// distinguishing the write chain (90) from the read chain (180).
    pub(crate) fn new(key: &[u8], iv: &[u8], kind: NneHashKind) -> Option<NneHash> {
        if key.len() < 5 || iv.len() < 16 {
            return None;
        }
        let mut keygen_key = [0u8; 16];
        keygen_key[..5].copy_from_slice(&key[..5]);
        keygen_key[5] = 0xFF;
        let mut keygen_chain = [0u8; 16];
        keygen_chain.copy_from_slice(&iv[..16]);

        let size = kind.size();
        let mut hash = NneHash {
            keygen_key,
            keygen_chain,
            buffer: [0u8; 32],
            enc_key: [0u8; 16],
            dec_key: [0u8; 16],
            enc_iv: [0u8; 16],
            dec_iv: [0u8; 16],
            enc_state: vec![0u8; size],
            dec_state: vec![0u8; size],
            kind,
        };
        hash.reinit();
        Some(hash)
    }

    /// The key evolution the reference drivers spell `Init`: the keygen
    /// cipher passes over the buffer once more, whose halves become the new
    /// keys and chains of every cipher here. The server runs it when the
    /// connection's reset marker crosses, and the client runs it at the same
    /// point or every hash after the reset validates against a state the
    /// server no longer holds.
    pub(crate) fn reinit(&mut self) {
        Self::chain_pass(&self.keygen_key, &mut self.keygen_chain, &mut self.buffer);
        let mut key = [0u8; 16];
        key.copy_from_slice(&self.buffer[..16]);
        let mut chain_iv = [0u8; 16];
        chain_iv.copy_from_slice(&self.buffer[16..]);
        self.keygen_key = key;
        self.keygen_chain = chain_iv;

        let mut enc_key = key;
        enc_key[5] = 90;
        self.enc_key = enc_key;
        self.enc_iv = chain_iv;

        let mut dec_key = key;
        dec_key[5] = 180;
        self.dec_key = dec_key;
        self.dec_iv = chain_iv;
    }

    /// One CBC pass over the chain state, keyed per direction and iv'd by the
    /// previous pass's tail block, which is what a persistent cipher's chain
    /// would compute; the wire's drivers spell it with stateful ciphers, the
    /// arithmetic is the same.
    fn chain_pass(key: &[u8; 16], iv: &mut [u8; 16], state: &mut [u8]) {
        // The chain re-encrypts the state itself each pass, the way the
        // reference drivers spell it, and the last ciphertext block is the
        // next pass's chaining value, which a fresh cipher fed it reproduces
        // block for block.
        let enc = Aes128CbcEnc::new_from_slices(key, iv)
            .expect("key and iv sizes are fixed at activation");
        let input = state.to_vec();
        enc.encrypt_padded_b2b::<aes::cipher::block_padding::NoPadding>(
            &input, state,
        )
        .expect("the chain state is a block multiple by construction");
        iv.copy_from_slice(&state[state.len() - 16..]);
    }

    /// The hash a payload carries on write: the write chain's next output
    /// concatenated after it, hashed together.
    pub(crate) fn compute(&mut self, input: &[u8]) -> Vec<u8> {
        Self::chain_pass(&self.enc_key, &mut self.enc_iv, &mut self.enc_state);
        let mut data = input.to_vec();
        data.extend(&self.enc_state);
        self.kind.digest(&data)
    }

    /// Validates a payload as read and hands back its bytes without the hash.
    pub(crate) fn validate(&mut self, input: &[u8]) -> Result<Vec<u8>, Error> {
        let size = self.kind.size();
        if input.len() <= size {
            return Err(Error::not_implemented(
                "an integrity failure on the wire".to_string(),
            ));
        }
        let (original, received) = input.split_at(input.len() - size);
        Self::chain_pass(&self.dec_key, &mut self.dec_iv, &mut self.dec_state);
        let mut data = original.to_vec();
        data.extend(&self.dec_state);
        if self.kind.digest(&data) == received {
            Ok(original.to_vec())
        } else {
            Err(Error::not_implemented(
                "an integrity failure on the wire".to_string(),
            ))
        }
    }
}

/// Reads one ANO primitive packet: a 2-byte length, a 2-byte type, then the
/// payload. `expected_type` is the type the grammar of the exchange puts
/// here; a mismatch is a server speaking something else.
pub(crate) struct AnoReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> AnoReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn read_header(&mut self, expected_type: u16) -> Result<usize, Error> {
        if self.remaining() < 4 {
            return Err(ano_error("the server's negotiation packet ran short"));
        }
        let length = u16::from_be_bytes(
            self.data[self.pos..self.pos + 2].try_into().unwrap(),
        ) as usize;
        let packet_type = u16::from_be_bytes(
            self.data[self.pos + 2..self.pos + 4].try_into().unwrap(),
        );
        self.pos += 4;
        if packet_type != expected_type {
            return Err(ano_error("the server's negotiation spoke out of order"));
        }
        if length > self.remaining() {
            return Err(ano_error("the server's negotiation packet ran short"));
        }
        Ok(length)
    }

    fn take(&mut self, length: usize) -> &'a [u8] {
        let slice = &self.data[self.pos..self.pos + length];
        self.pos += length;
        slice
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, Error> {
        self.read_header(2)?;
        Ok(self.take(1)[0])
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, Error> {
        self.read_header(3)?;
        let bytes = self.take(2);
        Ok(u16::from_be_bytes(bytes.try_into().unwrap()))
    }

    #[allow(dead_code)]
    pub(crate) fn read_u32(&mut self) -> Result<u32, Error> {
        self.read_header(4)?;
        let bytes = self.take(4);
        Ok(u32::from_be_bytes(bytes.try_into().unwrap()))
    }

    pub(crate) fn read_version(&mut self) -> Result<u32, Error> {
        self.read_header(5)?;
        let bytes = self.take(4);
        Ok(u32::from_be_bytes(bytes.try_into().unwrap()))
    }

    pub(crate) fn read_status(&mut self) -> Result<u16, Error> {
        self.read_header(6)?;
        let bytes = self.take(2);
        Ok(u16::from_be_bytes(bytes.try_into().unwrap()))
    }

    pub(crate) fn read_bytes(&mut self) -> Result<Vec<u8>, Error> {
        let length = self.read_header(1)?;
        Ok(self.take(length).to_vec())
    }

    #[allow(dead_code)]
    pub(crate) fn read_string(&mut self) -> Result<String, Error> {
        let length = self.read_header(0)?;
        Ok(String::from_utf8_lossy(self.take(length)).to_string())
    }
}

/// Writes ANO primitives the same way.
pub(crate) struct AnoWriter {
    pub(crate) data: Vec<u8>,
}

impl AnoWriter {
    pub(crate) fn new() -> Self {
        Self { data: Vec::new() }
    }

    fn write_header(&mut self, length: usize, packet_type: u16) {
        self.data.extend((length as u16).to_be_bytes());
        self.data.extend(packet_type.to_be_bytes());
    }

    pub(crate) fn write_u8(&mut self, value: u8) {
        self.write_header(1, 2);
        self.data.push(value);
    }

    pub(crate) fn write_u16(&mut self, value: u16) {
        self.write_header(2, 3);
        self.data.extend(value.to_be_bytes());
    }

    pub(crate) fn write_version(&mut self, version: u32) {
        self.write_header(4, 5);
        self.data.extend(version.to_be_bytes());
    }

    pub(crate) fn write_status(&mut self, status: u16) {
        self.write_header(2, 6);
        self.data.extend(status.to_be_bytes());
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_header(bytes.len(), 1);
        self.data.extend(bytes);
    }

    pub(crate) fn write_string(&mut self, value: &str) {
        self.write_header(value.len(), 0);
        self.data.extend(value.as_bytes());
    }
}

fn ano_error(detail: &str) -> Error {
    Error::not_implemented(format!(
        "advanced negotiation failed: {detail}"
    ))
}

/// One service's block inside the negotiation payload.
fn write_service_header(out: &mut Vec<u8>, service_type: u16, sub_packets: u16) {
    out.extend(service_type.to_be_bytes());
    out.extend(sub_packets.to_be_bytes());
    out.extend(0u32.to_be_bytes());
}

/// The full client negotiation payload, ahead of the key exchange answer.
pub(crate) fn client_negotiation() -> Vec<u8> {
    let mut services = Vec::new();

    // Supervisor: magic client id and the service order it speaks in.
    write_service_header(&mut services, SERVICE_SUPERVISOR, 3);
    let mut writer = AnoWriter::new();
    writer.write_version(ANO_VERSION);
    writer.write_bytes(&[0, 0, 16, 28, 102, 236, 40, 234]);
    // UB2 array of service types.
    writer.write_header(10 + 8, 1);
    writer.data.extend(0xDEADBEEFu32.to_be_bytes());
    writer.data.extend(3u16.to_be_bytes());
    writer.data.extend(4u32.to_be_bytes());
    for service in [SERVICE_SUPERVISOR, SERVICE_AUTH, SERVICE_ENCRYPTION, SERVICE_INTEGRITY] {
        writer.data.extend(service.to_be_bytes());
    }
    services.extend(&writer.data);

    // Authentication: no authentication service (NTS/KERBEROS5/TCPS), since
    // the driver authenticates with its own password verifier regardless.
    write_service_header(&mut services, SERVICE_AUTH, 3);
    let mut writer = AnoWriter::new();
    writer.write_version(ANO_VERSION);
    writer.write_u16(0xE0E1);
    writer.write_status(0xFCFF);
    services.extend(&writer.data);

    // Encryption: the full set go-ora offers, in its order. RC4 and DES are
    // weak, but the negotiation only offers them; what activates is what the
    // server picks, and a server that requires encryption picks AES.
    write_service_header(&mut services, SERVICE_ENCRYPTION, 3);
    let mut writer = AnoWriter::new();
    writer.write_version(ANO_VERSION);
    writer.write_bytes(&[ENC_NONE, ENC_AES128, ENC_AES192, ENC_AES256]);
    writer.write_u8(1);
    services.extend(&writer.data);

    // Integrity: none. Offering a hash algorithm would make the server send
    // its Diffie-Hellman parameters in the integrity service, and NNE keys
    // itself off that same exchange -- so integrity is how encryption gets
    // its key, not a feature of its own here.
    write_service_header(&mut services, SERVICE_INTEGRITY, 2);
    let mut writer = AnoWriter::new();
    writer.write_version(ANO_VERSION);
    writer.write_bytes(&[0, 4, 5, 6]);
    services.extend(&writer.data);

    services
}

/// Wraps the services payload in the ANO header the packet carries.
pub(crate) fn negotiation_packet(services: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(0xDEADBEEFu32.to_be_bytes());
    out.extend(((services.len() + 13) as u16).to_be_bytes());
    out.extend(ANO_VERSION.to_be_bytes());
    out.extend(4u16.to_be_bytes()); // service count
    out.push(0); // error flags
    out.extend(services);
    out
}

/// The server's negotiation answer, parsed: which encryption algorithm it
/// picked, and if it sent Diffie-Hellman parameters, everything the session
/// key derivation needs.
pub(crate) struct ServerNegotiation {
    pub(crate) encryption_algo: u8,
    pub(crate) integrity_algo: u8,
    pub(crate) dh_generator: Vec<u8>,
    pub(crate) dh_prime: Vec<u8>,
    pub(crate) dh_server_public: Vec<u8>,
    pub(crate) iv: Vec<u8>,
}

pub(crate) fn parse_server_negotiation(
    data: &[u8],
) -> Result<(ServerNegotiation, Vec<u8>), Error> {
    if data.len() < 13 {
        return Err(ano_error("the server's negotiation packet ran short"));
    }
    let magic = u32::from_be_bytes(data[0..4].try_into().unwrap());
    if magic != 0xDEADBEEF {
        return Err(ano_error("the server did not answer the negotiation"));
    }
    let service_count = u16::from_be_bytes(data[10..12].try_into().unwrap());
    let mut reader = AnoReader::new(&data[13..]);

    let mut negotiation = ServerNegotiation {
        encryption_algo: ENC_NONE,
        integrity_algo: 0,
        dh_generator: Vec::new(),
        dh_prime: Vec::new(),
        dh_server_public: Vec::new(),
        iv: Vec::new(),
    };

    for _ in 0..service_count {
        if reader.remaining() < 8 {
            return Err(ano_error("the server's negotiation packet ran short"));
        }
        let service_type = u16::from_be_bytes(
            reader.take(2).try_into().unwrap(),
        );
        let sub_packets = u16::from_be_bytes(
            reader.take(2).try_into().unwrap(),
        ) as usize;
        let error_code = u32::from_be_bytes(
            reader.take(4).try_into().unwrap(),
        );
        if error_code != 0 {
            return Err(ano_error("the server refused a negotiation service"));
        }
        match service_type {
            SERVICE_ENCRYPTION => {
                let _version = reader.read_version()?;
                negotiation.encryption_algo = reader.read_u8()?;
            }
            SERVICE_INTEGRITY => {
                let _version = reader.read_version()?;
                negotiation.integrity_algo = reader.read_u8()?;
                if sub_packets == 8 {
                    let generator_len = reader.read_u16()? as usize;
                    let prime_len = reader.read_u16()? as usize;
                    negotiation.dh_generator = reader.read_bytes()?;
                    negotiation.dh_prime = reader.read_bytes()?;
                    negotiation.dh_server_public = reader.read_bytes()?;
                    negotiation.iv = reader.read_bytes()?;
                    if generator_len == 0 || prime_len == 0 {
                        return Err(ano_error(
                            "the server sent empty Diffie-Hellman parameters",
                        ));
                    }
                }
            }
            SERVICE_AUTH => {
                let _version = reader.read_version()?;
                let status = reader.read_status()?;
                if status == 0xFAFF && sub_packets > 2 {
                    let _ = reader.read_u8()?;
                    let _name = reader.read_string()?;
                    if sub_packets > 4 {
                        let _ = reader.read_version()?;
                        let _ = reader.read_u32()?;
                        let _ = reader.read_u32()?;
                    }
                }
            }
            SERVICE_SUPERVISOR => {
                let _version = reader.read_version()?;
                let _status = reader.read_status()?;
                // The array answer is not needed to proceed.
                let length = reader.read_header(1)?;
                reader.take(length);
            }
            _ => {
                return Err(ano_error("the server named a service unknown here"));
            }
        }
    }

    if std::env::var("RSO_DEBUG_NNE").is_ok() {
        eprintln!(
            "nne: enc_algo={} int_algo={} gen_len={} prime_len={} pub_len={} iv_len={} iv_hex={}",
            negotiation.encryption_algo,
            negotiation.integrity_algo,
            negotiation.dh_generator.len(),
            negotiation.dh_prime.len(),
            negotiation.dh_server_public.len(),
            negotiation.iv.len(),
            negotiation.iv.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        );
    }

    // Diffie-Hellman: the client's key pair, answered back to the server.
    let mut client_public = Vec::new();
    if !negotiation.dh_prime.is_empty() {
        let byte_len = negotiation.dh_prime.len();
        let mut private_bytes = vec![0u8; byte_len];
        rand::rng().fill(&mut private_bytes[..]);
        let generator = BigUint::from_bytes_be(&negotiation.dh_generator);
        let prime = BigUint::from_bytes_be(&negotiation.dh_prime);
        let private = BigUint::from_bytes_be(&private_bytes);
        let server_public = BigUint::from_bytes_be(&negotiation.dh_server_public);

        let public = generator.modpow(&private, &prime);
        let shared = server_public.modpow(&private, &prime);

        client_public = vec![0u8; byte_len];
        let public_bytes = public.to_bytes_be();
        client_public[byte_len - public_bytes.len()..].copy_from_slice(&public_bytes);

        let mut shared_bytes = vec![0u8; byte_len];
        let shared_be = shared.to_bytes_be();
        shared_bytes[byte_len - shared_be.len()..].copy_from_slice(&shared_be);
        // The shared secret becomes the session key the cipher activates
        // with; it rides back inside the negotiation struct.
        negotiation.dh_generator = shared_bytes;
    }

    Ok((negotiation, client_public))
}

/// The answer carrying the client's Diffie-Hellman public key.
pub(crate) fn public_key_packet(client_public: &[u8]) -> Vec<u8> {
    let mut writer = AnoWriter::new();
    write_service_header(&mut writer.data, SERVICE_INTEGRITY, 1);
    writer.write_bytes(client_public);

    let mut out = Vec::new();
    out.extend(0xDEADBEEFu32.to_be_bytes());
    out.extend(((writer.data.len() + 13) as u16).to_be_bytes());
    out.extend(ANO_VERSION.to_be_bytes());
    out.extend(1u16.to_be_bytes());
    out.push(0);
    out.extend(&writer.data);
    out
}

/// Builds the integrity hash the negotiation settled on, keyed by the same
/// shared secret the cipher uses, or none when the server settled for none.
pub(crate) fn activate_hash(
    negotiation: &ServerNegotiation,
) -> Option<NneHash> {
    let kind = match negotiation.integrity_algo {
        4 => NneHashKind::Sha512,
        5 => NneHashKind::Sha256,
        6 => NneHashKind::Sha384,
        _ => return None,
    };
    // The shared secret rides in dh_generator after the exchange; see
    // activate_cipher.
    NneHash::new(&negotiation.dh_generator, &negotiation.iv, kind)
}

/// Builds the active cipher from the negotiated pieces, or none when the
/// server settled on no encryption.
pub(crate) fn activate_cipher(
    negotiation: &ServerNegotiation,
) -> Option<NneCipher> {
    let key_len = match negotiation.encryption_algo {
        ENC_AES128 => 16,
        ENC_AES192 => 24,
        ENC_AES256 => 32,
        _ => return None,
    };
    if negotiation.dh_generator.len() < key_len {
        return None;
    }
    Some(NneCipher {
        key: negotiation.dh_generator[..key_len].to_vec(),
        iv: vec![0u8; 16],
    })
}
