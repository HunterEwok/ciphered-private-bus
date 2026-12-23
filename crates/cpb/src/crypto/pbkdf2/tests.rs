// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `pbkdf2`: PBKDF2 against the examples that are published for the three
//! hashes a short bootstrapping code is stretched with.

use hmac::Hmac;

use super::super::unit_support::hex;
use super::*;

/// An example of a source: the strings are given in ASCII there.
struct Example {
    password: &'static [u8],
    salt: &'static [u8],
    iterations: u32,
    derived: &'static str,
}

/// PBKDF2-HMAC-SHA-256 (RFC 7914, Section 11).
const SHA256_EXAMPLES: [Example; 2] = [
    Example {
        password: b"passwd",
        salt: b"salt",
        iterations: 1,
        derived: "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
         49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
    },
    Example {
        password: b"Password",
        salt: b"NaCl",
        iterations: 80000,
        derived: "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56\
         a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
    },
];

/// PBKDF2 with `HMAC_GOSTR3411_2012_512` (RFC 9337, Appendix A), without the example of 16 777 216
/// iterations, which takes minutes.
#[cfg(feature = "suite-0x0005")]
const STREEBOG512_EXAMPLES: [Example; 5] = [
    Example {
        password: b"password",
        salt: b"salt",
        iterations: 1,
        derived: "64770af7f748c3b1c9ac831dbcfd85c26111b30a8a657ddc3056b80ca73e040d\
         2854fd36811f6d825cc4ab66ec0a68a490a9e5cf5156b3a2b7eecddbf9a16b47",
    },
    Example {
        password: b"password",
        salt: b"salt",
        iterations: 2,
        derived: "5a585bafdfbb6e8830d6d68aa3b43ac00d2e4aebce01c9b31c2caed56f0236d4\
         d34b2b8fbd2c4e89d54d46f50e47d45bbac301571743119e8d3c42ba66d348de",
    },
    Example {
        password: b"password",
        salt: b"salt",
        iterations: 4096,
        derived: "e52deb9a2d2aaff4e2ac9d47a41f34c20376591c67807f0477e32549dc341bc7\
         867c09841b6d58e29d0347c996301d55df0d34e47cf68f4e3c2cdaf1d9ab86c3",
    },
    Example {
        password: concat!("password", "PASSWORD", "password").as_bytes(),
        salt: b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
        iterations: 4096,
        derived: "b2d8f1245fc4d29274802057e4b54e0a0753aa22fc53760b301cf008679e58fe\
         4bee9addcae99ba2b0b20f431a9c5e50f395c89387d0945aedeca6eb4015dfc2\
         bd2421ee9bb71183ba882ceebfef259f33f9e27dc6178cb89dc37428cf9cc52a\
         2baa2d3a",
    },
    Example {
        password: b"pass\0word",
        salt: b"sa\0lt",
        iterations: 4096,
        derived: "50df062885b69801a3c10248eb0a27ab6e522ffeb20c991c660f001475d73a4e\
         167f782c18e97e92976d9c1d970831ea78ccb879f67068cdac1910740844e830",
    },
];

fn check<M: Mac + KeyInit + FixedOutput + Clone>(examples: &[Example]) {
    for example in examples {
        let expected = hex(example.derived);
        let mut derived = vec![0; expected.len()];
        let iterations = NonZeroU32::new(example.iterations).unwrap();
        pbkdf2::<M>(example.password, example.salt, iterations, &mut derived).unwrap();
        assert_eq!(derived, expected, "{} iterations", example.iterations);
    }
}

#[test]
fn hmac_sha256_gives_the_values_of_rfc_7914() {
    check::<Hmac<sha2::Sha256>>(&SHA256_EXAMPLES);
}

#[cfg(feature = "suite-0x0005")]
#[test]
fn hmac_streebog512_gives_the_values_of_rfc_9337() {
    check::<Hmac<streebog::Streebog512>>(&STREEBOG512_EXAMPLES);
}

/// A shorter output is the start of a longer one (RFC 8018, Section 5.2, step 4).
#[test]
fn a_short_output_is_the_start_of_a_long_one() {
    const LONG: usize = 80;
    let mut long = [0; LONG];
    pbkdf2::<Hmac<sha2::Sha256>>(b"password", b"salt", NonZeroU32::MIN, &mut long).unwrap();
    for length in 0..LONG {
        let mut short = vec![0; length];
        pbkdf2::<Hmac<sha2::Sha256>>(b"password", b"salt", NonZeroU32::MIN, &mut short).unwrap();
        assert_eq!(short, long[..length]);
    }
}

/// Every test of a file of Project Wycheproof (`crates/cpb/testdata/sources.txt`).
#[cfg(cpb_published_vectors)]
fn wycheproof<M: Mac + KeyInit + FixedOutput + Clone>(file: &str, expected_tests: usize) {
    let vectors: serde_json::Value = serde_json::from_str(&super::super::unit_support::published(file)).unwrap();
    let mut count: usize = 0;
    for group in vectors["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            let bytes = |name: &str| hex(test[name].as_str().unwrap());
            let iterations = u32::try_from(test["iterationCount"].as_u64().unwrap()).unwrap();
            let expected = bytes("dk");
            let mut derived = vec![0; expected.len()];
            pbkdf2::<M>(&bytes("password"), &bytes("salt"), NonZeroU32::new(iterations).unwrap(), &mut derived)
                .unwrap();
            assert_eq!(derived == expected, test["result"] == "valid", "{file}: test {}", test["tcId"]);
            count = count.checked_add(1).unwrap();
        }
    }
    assert_eq!(count, expected_tests, "{file}");
}

#[cfg(all(cpb_published_vectors, any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003")))]
#[test]
fn wycheproof_hmac_sha256() {
    const TESTS: usize = 60;
    wycheproof::<Hmac<sha2::Sha256>>("pbkdf2_hmacsha256_test.json", TESTS);
}

#[cfg(all(cpb_published_vectors, feature = "suite-0x0004"))]
#[test]
fn wycheproof_hmac_sha512() {
    const TESTS: usize = 58;
    wycheproof::<Hmac<sha2::Sha512>>("pbkdf2_hmacsha512_test.json", TESTS);
}
