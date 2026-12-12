//! One ignored stub per `[open]` row of `ROADMAP.md`. A stub moves to the owning module's tests when the row is
//! built.

#[test]
#[ignore = "pop3.client.pipelining"]
fn client_pipelining() {
    unimplemented!()
}

#[test]
#[ignore = "pop3.auth.sasl"]
fn auth_sasl_mechanisms() {
    unimplemented!()
}

#[test]
#[ignore = "pop3.auth.apop-digest"]
fn apop_digest() {
    unimplemented!()
}

#[test]
#[ignore = "pop3.utf8.saslprep"]
fn utf8_saslprep() {
    unimplemented!()
}

#[test]
#[ignore = "pop3.utf8.lang-server"]
fn server_lang() {
    unimplemented!()
}

#[test]
#[ignore = "pop3.server.stream"]
fn server_streams_a_message() {
    unimplemented!()
}

#[test]
#[ignore = "pop3.tls.driver"]
fn tls_driver() {
    unimplemented!()
}

#[test]
#[ignore = "pop3.interop.server"]
fn interop_with_a_real_server() {
    unimplemented!()
}
