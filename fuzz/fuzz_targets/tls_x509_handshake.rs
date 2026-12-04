#![no_main]

use libfuzzer_sys::fuzz_target;

use conduit::native::tls::handshake::{
    parse_certificate_verify, parse_encrypted_extensions, parse_server_hello, parse_tls13_certificate,
};
use conduit::native::tls::pem::decode_pem_certificates;
use conduit::native::tls::x509::parse_x509;

fuzz_target!(|data: &[u8]| {
    let _ = parse_x509(data);
    let _ = decode_pem_certificates(data);
    let _ = parse_server_hello(data);
    let _ = parse_encrypted_extensions(data);
    let _ = parse_tls13_certificate(data);
    let _ = parse_certificate_verify(data);
});
