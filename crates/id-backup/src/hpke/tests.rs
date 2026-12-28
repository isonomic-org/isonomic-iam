// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The CFRG test vectors of RFC 9180 for base mode with HKDF-SHA256 and
//! ChaCha20-Poly1305, first message.

use super::{open, seal, seal_from, Agreement, Kem, Sealed, Secret};

struct Vector {
    kem: Kem,
    sk_e: &'static str,
    sk_r: &'static str,
    pk_r: &'static str,
    enc: &'static str,
    ct: &'static str,
}

const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
const AAD: &str = "436f756e742d30";
const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";

const VECTORS: [Vector; 2] = [
    Vector {
        kem: Kem::X25519,
        sk_e: "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
        sk_r: "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
        pk_r: "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
        enc: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        ct: "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db\
             21993c62ce81883d2dd1b51a28",
    },
    Vector {
        kem: Kem::P256,
        sk_e: "7550253e1147aae48839c1f8af80d2770fb7a4c763afe7d0afa7e0f42a5b3689",
        sk_r: "a4d1c55836aa30f9b3fbb6ac98d338c877c2867dd3a77396d13f68d3ab150d3b",
        pk_r: "04a697bffde9405c992883c5c439d6cc358170b51af72812333b015621dc0f40\
               bad9bb726f68a5c013806a790ec716ab8669f84f6b694596c2987cf35baba2a006",
        enc: "04c07836a0206e04e31d8ae99bfd549380b072a1b1b82e563c935c095827824f\
              c1559eac6fb9e3c70cd3193968994e7fe9781aa103f5b50e934b5b2f387e381291",
        ct: "6469c41c5c81d3aa85432531ecf6460ec945bde1eb428cb2fedf7a29f5a685b4\
             ccb0d057f03ea2952a27bb458b",
    },
];

fn bytes(hex: &str) -> Vec<u8> {
    let hex: String = hex.split_whitespace().collect();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

fn secret(kem: Kem, hex: &str) -> Secret {
    let bytes: [u8; 32] = bytes(hex).try_into().expect("32 bytes");
    Secret::new(kem, &bytes).expect("a secret")
}

#[test]
fn seals_and_opens_as_the_rfc_says() {
    let (info, aad, pt) = (bytes(INFO), bytes(AAD), bytes(PT));
    for v in &VECTORS {
        let recipient = secret(v.kem, v.sk_r);
        assert_eq!(recipient.public_key(), bytes(v.pk_r));
        let ephemeral = secret(v.kem, v.sk_e);
        let sealed = seal_from(&ephemeral, &bytes(v.pk_r), (&info, &aad), &pt);
        let expected = Sealed {
            enc: bytes(v.enc),
            ciphertext: bytes(v.ct),
        };
        assert_eq!(sealed.as_ref(), Some(&expected), "{:?}", v.kem);
        let opened = open(&recipient, &expected, (&info, &aad));
        assert_eq!(opened.as_deref().map(Vec::as_slice), Some(pt.as_slice()));
    }
}

#[test]
fn opens_nothing_changed_or_for_another_key() {
    let (info, aad, pt) = (bytes(INFO), bytes(AAD), bytes(PT));
    for v in &VECTORS {
        let recipient = secret(v.kem, v.sk_r);
        let good = Sealed {
            enc: bytes(v.enc),
            ciphertext: bytes(v.ct),
        };
        let mut flipped = good.clone();
        flipped.ciphertext[0] ^= 1;
        let mut moved = good.clone();
        moved.enc[5] ^= 1;
        for sealed in [&flipped, &moved] {
            assert!(open(&recipient, sealed, (&info, &aad)).is_none());
        }
        assert!(open(&recipient, &good, (&info, b"other")).is_none());
        assert!(open(&recipient, &good, (b"other", &aad)).is_none());
        let other = Secret::generate(v.kem);
        assert!(open(&other, &good, (&info, &aad)).is_none());
        let fresh = seal((v.kem, &recipient.public_key()), (&info, &aad), &pt);
        let fresh = fresh.expect("sealed");
        assert_ne!(fresh.enc, good.enc);
        assert!(open(&recipient, &fresh, (&info, &aad)).is_some());
    }
}
