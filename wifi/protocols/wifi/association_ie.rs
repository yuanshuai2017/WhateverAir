//! Advertise only client-supported RSN combinations.
pub const CLIENT_RSN: [u8; 22] = [
    48, 20, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0,
];
pub const CLIENT_RSN_TKIP_GROUP: [u8; 22] = [
    48, 20, 1, 0, 0, 15, 172, 2, 1, 0, 0, 15, 172, 4, 1, 0, 0, 15, 172, 2, 0, 0,
];

pub fn tkip_group(rsn_ie: &[u8]) -> bool {
    rsn_ie.get(4..8) == Some(&[0, 15, 172, 2])
}

pub const fn client_rsn(tkip: bool) -> &'static [u8; 22] {
    if tkip {
        &CLIENT_RSN_TKIP_GROUP
    } else {
        &CLIENT_RSN
    }
}
