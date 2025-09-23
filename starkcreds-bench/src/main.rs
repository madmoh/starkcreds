use std::{env, time::Instant};

use blsful::inner_types::*;
use credx::{
    blind::BlindCredentialRequest,
    claim::{
        ClaimData, ClaimType, ClaimValidator, EnumerationClaim, HashedClaim, NumberClaim,
        RevocationClaim, ScalarClaim,
    },
    create_domain_proof_generator,
    credential::{ClaimSchema, CredentialSchema},
    issuer::Issuer,
    knox::bbs::BbsScheme,
    prelude::{
        CommitmentStatement, MembershipClaim, MembershipCredential, MembershipRegistry,
        MembershipSigningKey, MembershipStatement, MembershipVerificationKey, PresentationSchema,
        RangeStatement, RevocationStatement, SignatureStatement,
        VerifiableEncryptionDecryptionStatement, VerifiableEncryptionStatement,
    },
    presentation::Presentation,
    random_string,
};
// use criterion::{criterion_group, criterion_main, Criterion};
use indexmap::indexmap;
use maplit::{btreemap, btreeset};
use rand::{thread_rng, RngCore};
// use serde_json::Number;
// use std::collections::{BTreeMap, BTreeSet};

fn performance_claim_count(count: usize) {
    // 1 Issuer: Define Credential Schema
    let mut claims_schema = Vec::with_capacity(1 + count);
    claims_schema.push(ClaimSchema {
        claim_type: ClaimType::Revocation,
        label: "RevocationClaimLabel".to_string(),
        print_friendly: false,
        validators: vec![],
    });
    claims_schema.extend((1..=count).map(|i| ClaimSchema {
        claim_type: ClaimType::Hashed,
        label: format!("RevocationClaimLabel{}", i),
        print_friendly: false,
        validators: vec![],
    }));
    // println!("{:?}", claims_schema);
    let timer = Instant::now();
    let credential_schema = CredentialSchema::new(
        Some("CredentialLabel"),
        Some("CredentialDescription"),
        &vec![],
        &claims_schema,
    )
    .expect("Failure");
    let (issuer_public, mut issuer) = Issuer::<BbsScheme>::new(&credential_schema);
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},1,{:?}",
        0,
        3,
        0,
        0,
        0,
        count,
        timer.elapsed()
    );

    // 2A Issuer: Sign Credential (without blind claims)
    let revocation_claim_data = "RevocationClaimData";
    let mut hashed_claim_data = vec![0u8; 1_000_000 / count];
    thread_rng().fill_bytes(&mut hashed_claim_data);
    let mut claims_data = Vec::with_capacity(1 + count);
    claims_data.push(ClaimData::from(RevocationClaim::from(
        revocation_claim_data,
    )));
    claims_data.extend(
        std::iter::repeat(ClaimData::from(HashedClaim::from(hashed_claim_data))).take(count),
    );

    let timer = Instant::now();
    let credential = issuer.sign_credential(&claims_data).expect("Error");
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},2A,{:?}",
        0,
        3,
        0,
        0,
        0,
        count,
        timer.elapsed()
    );

    // 4 Verifier: Define Presentation Schema
    let timer = Instant::now();
    let sig_st = SignatureStatement {
        id: random_string(16, thread_rng()),
        disclosed: btreeset! {},
        issuer: issuer_public.clone(),
    };
    let statements = vec![sig_st.clone().into()];
    let pres_schema = PresentationSchema::new(&statements);
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},4,{:?}",
        0,
        3,
        0,
        0,
        0,
        count,
        timer.elapsed()
    );

    // 5 Holder: Generate Presentation
    let timer = Instant::now();
    let mut nonce = [0u8; 16];
    thread_rng().fill_bytes(&mut nonce);
    let pres_credentials = indexmap! {sig_st.id.clone() => credential.credential.into()};
    let presentation =
        Presentation::create(&pres_credentials, &pres_schema, &nonce).expect("Error");
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},5,{:?}",
        0,
        3,
        0,
        0,
        0,
        count,
        timer.elapsed()
    );

    // 6 Verifier: Verify Presentation
    let timer = Instant::now();
    presentation.verify(&pres_schema, &nonce).expect("Error");
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},6,{:?}",
        0,
        3,
        0,
        0,
        0,
        count,
        timer.elapsed()
    );
}

fn performance_claim_size(size: usize) {
    // 1 Issuer: Define Credential Schema
    let timer = Instant::now();
    let validators = vec![];
    let claims_schema = vec![
        ClaimSchema {
            claim_type: ClaimType::Revocation,
            label: "RevocationClaimLabel".to_string(),
            print_friendly: false,
            validators: validators.clone(),
        },
        ClaimSchema {
            claim_type: ClaimType::Hashed,
            label: "HashedClaimLabel".to_string(),
            print_friendly: false,
            validators: validators.clone(),
        },
    ];
    let blind_labels = vec![];
    let credential_schema = CredentialSchema::new(
        Some("CredentialLabel"),
        Some("CredentialDescription"),
        &blind_labels,
        &claims_schema,
    )
    .expect("Failure");
    let (issuer_public, mut issuer) = Issuer::<BbsScheme>::new(&credential_schema);
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},1,{:?}",
        0,
        3,
        0,
        0,
        0,
        size,
        timer.elapsed()
    );

    // 2A Issuer: Sign Credential (without blind claims)
    let revocation_claim_data = "RevocationClaimData";
    let mut hashed_claim_data = vec![0u8; size];
    thread_rng().fill_bytes(&mut hashed_claim_data);

    let timer = Instant::now();
    let claims_data = vec![
        ClaimData::from(RevocationClaim::from(revocation_claim_data)),
        ClaimData::from(HashedClaim::from(hashed_claim_data)),
    ];
    let credential = issuer.sign_credential(&claims_data).expect("Error");
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},2A,{:?}",
        0,
        3,
        0,
        0,
        0,
        size,
        timer.elapsed()
    );

    // 4 Verifier: Define Presentation Schema
    let timer = Instant::now();
    let disclosed_claims = btreeset! {};
    let sig_st = SignatureStatement {
        id: random_string(16, thread_rng()),
        disclosed: disclosed_claims,
        issuer: issuer_public.clone(),
    };
    let statements = vec![sig_st.clone().into()];
    let pres_schema = PresentationSchema::new(&statements);
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},4,{:?}",
        0,
        3,
        0,
        0,
        0,
        size,
        timer.elapsed()
    );

    // 5 Holder: Generate Presentation
    let timer = Instant::now();
    let mut nonce = [0u8; 16];
    thread_rng().fill_bytes(&mut nonce);
    let pres_credentials = indexmap! {sig_st.id.clone() => credential.credential.into()};
    let presentation =
        Presentation::create(&pres_credentials, &pres_schema, &nonce).expect("Error");
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},5,{:?}",
        0,
        3,
        0,
        0,
        0,
        size,
        timer.elapsed()
    );

    // 6 Verifier: Verify Presentation
    let timer = Instant::now();
    presentation.verify(&pres_schema, &nonce).expect("Error");
    println!(
        "{:?},{:?},{:?},{:?},{:?},{:?},6,{:?}",
        0,
        3,
        0,
        0,
        0,
        size,
        timer.elapsed()
    );
}

fn schema_issue_present_verify(validator: u8, claim: u8, blind: u8, statement: u8, disclose: u8) {
    // 1 Issuer: Define Credential Schema
    assert!(
        validator < 4,
        "0: None;
         1: Length;
         2: Range;
         3: AnyOne"
    );
    assert!(
        claim < 5,
        "0: Revocation;
         1: R+Number;
         2: R+Enumeration;
         3: R+Hashed;
         4: R+Scalar"
    );
    assert!(
        blind < 2,
        "0: No;
         1: Yes (claim > 0 is blinded)"
    );
    assert!(
        statement < 7,
        "0: Signature;
         1: Commitment;
         2: Range;
         3: Revocation;
         4: VerifiableEncryption;
         5: VerifiableEncryptionDecryption;
         6: Membership"
    );
    assert!(
        disclose < 2,
        "0: No;
         1: Yes"
    );

    let timer = Instant::now();
    let revocation_claim_data = "RevocationClaimData";
    let number_claim_data = 123;
    let enumeration_claim_data = EnumerationClaim {
        dst: "EnumerationClaimDST".to_string(),
        value: 1,
        total_values: 100,
    };
    let hashed_claim_data = vec![1, 2, 3];
    let scalar_claim_data = Scalar::random(rand_core::OsRng);

    let validators = match validator {
        0 => Some(vec![]),
        1 => Some(vec![ClaimValidator::Length {
            min: Some(3),
            max: Some(50),
        }]),
        2 => Some(vec![ClaimValidator::Range {
            min: Some(0),
            max: Some(u8::MAX as isize),
        }]),
        3 => Some(vec![ClaimValidator::AnyOne(vec![
            RevocationClaim::from(revocation_claim_data).into(),
            NumberClaim::from(number_claim_data.clone()).into(),
            EnumerationClaim::from(enumeration_claim_data.clone()).into(),
            HashedClaim::from(hashed_claim_data.clone()).into(),
            ScalarClaim::from(scalar_claim_data.clone()).into(),
        ])]),
        _ => None,
    }
    .unwrap();

    let revocation_label = "RevocationClaimLabel";
    let revocation_claim = ClaimSchema {
        claim_type: ClaimType::Revocation,
        label: "RevocationClaimLabel".to_string(),
        print_friendly: false,
        validators: validators.clone(),
    };
    let revocation_data = ClaimData::from(RevocationClaim::from(revocation_claim_data));

    let (claims_label, claims_schema, claims_data) = match claim {
        0 => {
            let labels = vec![revocation_label];
            let schemas = vec![revocation_claim];
            let datas = vec![revocation_data];
            Some((labels, schemas, datas))
        }
        1 => {
            let labels = vec![revocation_label, "NumberClaimLabel"];
            let schemas = vec![
                revocation_claim.clone(),
                ClaimSchema {
                    claim_type: ClaimType::Number,
                    label: "NumberClaimLabel".to_string(),
                    print_friendly: false,
                    validators: validators.clone(),
                },
            ];
            let datas = vec![
                revocation_data.clone(),
                ClaimData::from(NumberClaim::from(number_claim_data)),
            ];
            Some((labels, schemas, datas))
        }
        2 => {
            let labels = vec![revocation_label, "EnumerationClaimLabel"];
            let schemas = vec![
                revocation_claim.clone(),
                ClaimSchema {
                    claim_type: ClaimType::Enumeration,
                    label: "EnumerationClaimLabel".to_string(),
                    print_friendly: false,
                    validators: validators.clone(),
                },
            ];
            let datas = vec![
                revocation_data.clone(),
                ClaimData::from(EnumerationClaim::from(enumeration_claim_data)),
            ];
            Some((labels, schemas, datas))
        }
        3 => {
            let labels = vec![revocation_label, "HashedClaimLabel"];
            let schemas = vec![
                revocation_claim.clone(),
                ClaimSchema {
                    claim_type: ClaimType::Hashed,
                    label: "HashedClaimLabel".to_string(),
                    print_friendly: false,
                    validators: validators.clone(),
                },
            ];
            let datas = vec![
                revocation_data.clone(),
                ClaimData::from(HashedClaim::from(hashed_claim_data)),
            ];
            Some((labels, schemas, datas))
        }
        4 => {
            let labels = vec![revocation_label, "ScalarClaimLabel"];
            let schemas = vec![
                revocation_claim.clone(),
                ClaimSchema {
                    claim_type: ClaimType::Scalar,
                    label: "ScalarClaimLabel".to_string(),
                    print_friendly: false,
                    validators: validators.clone(),
                },
            ];
            let datas = vec![
                revocation_data.clone(),
                ClaimData::from(ScalarClaim::from(scalar_claim_data)),
            ];
            Some((labels, schemas, datas))
        }
        _ => None,
    }
    .unwrap();

    let blind_labels = match blind {
        1 => vec![*claims_label.last().unwrap()],
        _ => vec![],
    };
    let credential_schema = CredentialSchema::new(
        Some("CredentialLabel"),
        Some("CredentialDescription"),
        &blind_labels,
        &claims_schema,
    )
    .expect("Failure");
    let (issuer_public, mut issuer) = Issuer::<BbsScheme>::new(&credential_schema);
    println!(
        "{:?},{:?},{:?},{:?},{:?},1,{:?}",
        validator,
        claim,
        blind,
        statement,
        disclose,
        timer.elapsed()
    );

    let credential = match blind {
        0 => {
            // 2A Issuer: Sign Credential (without blind claims)
            let timer = Instant::now();
            let credential = issuer.sign_credential(&claims_data).expect("Error");
            println!(
                "{:?},{:?},{:?},{:?},{:?},2A,{:?}",
                validator,
                claim,
                blind,
                statement,
                disclose,
                timer.elapsed()
            );
            Some(credential)
        }
        1 => {
            // 2B1 Holder: Prepare blind claims and request
            let timer = Instant::now();
            let blind_claims = btreemap! {
              claims_label.last().unwrap().to_string() => claims_data.last().unwrap().clone()
            };
            let (request, blinder) =
                BlindCredentialRequest::new(&issuer_public, &blind_claims).expect("Error");
            println!(
                "{:?},{:?},{:?},{:?},{:?},2B1,{:?}",
                validator,
                claim,
                blind,
                statement,
                disclose,
                timer.elapsed()
            );

            // 2B2 Issuer: Sign Credential (with blind claims)
            let timer = Instant::now();
            let clear_claims = btreemap! {
              claims_label.first().unwrap().to_string() => claims_data.first().unwrap().clone()
            };
            let blind_bundle = issuer
                .blind_sign_credential(&request, &clear_claims)
                .expect("Error");
            println!(
                "{:?},{:?},{:?},{:?},{:?},2B2,{:?}",
                validator,
                claim,
                blind,
                statement,
                disclose,
                timer.elapsed()
            );

            // 2B3 Holder: Unblind Credential (with blind claims)
            let timer = Instant::now();
            let credential = blind_bundle
                .to_unblinded(&blind_claims, blinder)
                .expect("Error");
            println!(
                "{:?},{:?},{:?},{:?},{:?},2B3,{:?}",
                validator,
                claim,
                blind,
                statement,
                disclose,
                timer.elapsed()
            );
            Some(credential)
        }
        _ => None,
    }
    .unwrap();

    // 3 Holder: Generate dummy keys and registry (MembershipStatement)
    let dummies = match statement {
        6 => {
            let timer = Instant::now();
            let dummy_sk = MembershipSigningKey::new(None);
            let dummy_vk = MembershipVerificationKey::from(&dummy_sk);
            let dummy_registry = MembershipRegistry::random(thread_rng());
            println!(
                "{:?},{:?},{:?},{:?},{:?},3,{:?}",
                validator,
                claim,
                blind,
                statement,
                disclose,
                timer.elapsed()
            );
            Some((dummy_sk, dummy_vk, dummy_registry))
        }
        _ => None,
    };

    // 4 Verifier: Define Presentation Schema
    let timer = Instant::now();
    let disclosed_claims = match disclose {
        1 => btreeset! {claims_label.last().unwrap().to_string()},
        _ => btreeset! {},
    };

    let sig_st = SignatureStatement {
        id: random_string(16, thread_rng()),
        disclosed: disclosed_claims,
        issuer: issuer_public.clone(),
    };

    let statements: Vec<credx::prelude::Statements<BbsScheme>> = match statement {
        0 => Some(vec![sig_st.clone().into()]),
        1 => {
            let comm_st = CommitmentStatement {
                id: random_string(16, thread_rng()),
                reference_id: sig_st.id.clone(),
                message_generator: create_domain_proof_generator(b"message generator"),
                blinder_generator: create_domain_proof_generator(b"blinder generator"),
                claim: claims_label.len() - 1,
            };
            Some(vec![sig_st.clone().into(), comm_st.clone().into()])
        }
        2 => {
            let comm_st = CommitmentStatement {
                id: random_string(16, thread_rng()),
                reference_id: sig_st.id.clone(),
                message_generator: create_domain_proof_generator(b"message generator"),
                blinder_generator: create_domain_proof_generator(b"blinder generator"),
                claim: claims_label.len() - 1,
            };
            let range_st = RangeStatement {
                id: random_string(16, thread_rng()),
                reference_id: comm_st.id.clone(),
                signature_id: sig_st.id.clone(),
                claim: claims_label.len() - 1,
                lower: Some(0),
                upper: Some(44829),
            };
            Some(vec![
                sig_st.clone().into(),
                comm_st.clone().into(),
                range_st.clone().into(),
            ])
        }
        3 => {
            let rev_st = RevocationStatement {
                id: random_string(16, thread_rng()),
                reference_id: sig_st.id.clone(),
                accumulator: issuer_public.revocation_registry,
                verification_key: issuer_public.revocation_verifying_key,
                claim: 0,
            };
            Some(vec![sig_st.clone().into(), rev_st.clone().into()])
        }
        4 => {
            let verenc_st = VerifiableEncryptionStatement {
                id: random_string(16, thread_rng()),
                reference_id: sig_st.id.clone(),
                message_generator: G1Projective::GENERATOR,
                encryption_key: issuer_public.verifiable_encryption_key,
                claim: claims_label.len() - 1,
            };
            Some(vec![sig_st.clone().into(), verenc_st.clone().into()])
        }
        5 => {
            let verencdec_st = VerifiableEncryptionDecryptionStatement {
                id: random_string(16, thread_rng()),
                reference_id: sig_st.id.clone(),
                message_generator: G1Projective::GENERATOR,
                encryption_key: issuer_public.verifiable_encryption_key,
                claim: claims_label.len() - 1,
            };
            Some(vec![sig_st.clone().into(), verencdec_st.clone().into()])
        }
        6 => {
            let (_, dummy_vk, dummy_registry) = dummies.clone().unwrap();
            let mem_st = MembershipStatement {
                id: random_string(16, thread_rng()),
                reference_id: sig_st.id.clone(),
                accumulator: dummy_registry,
                verification_key: dummy_vk,
                claim: claims_label.len() - 1,
            };
            Some(vec![sig_st.clone().into(), mem_st.clone().into()])
        }
        _ => None,
    }
    .unwrap();
    let pres_schema = PresentationSchema::new(&statements);
    println!(
        "{:?},{:?},{:?},{:?},{:?},4,{:?}",
        validator,
        claim,
        blind,
        statement,
        disclose,
        timer.elapsed()
    );

    // 5 Holder: Generate Presentation
    let timer = Instant::now();
    let mut nonce = [0u8; 16];
    thread_rng().fill_bytes(&mut nonce);
    let pres_credentials = match statement {
        0..=5 => Some(indexmap! {sig_st.id.clone() => credential.credential.into()}),
        6 => {
            let (dummy_sk, _, dummy_registry) = dummies.unwrap();
            let dummy_membership_credential = MembershipCredential::new(
                MembershipClaim::from(credential.credential.claims.last().unwrap()).0,
                dummy_registry,
                &dummy_sk,
            );
            Some(indexmap! {
              sig_st.id.clone() => credential.credential.into(),
              statements[1].id().clone() => dummy_membership_credential.into()
            })
        }
        _ => None,
    }
    .unwrap();
    let presentation =
        Presentation::create(&pres_credentials, &pres_schema, &nonce).expect("Error");
    println!(
        "{:?},{:?},{:?},{:?},{:?},5,{:?}",
        validator,
        claim,
        blind,
        statement,
        disclose,
        timer.elapsed()
    );

    // 6 Verifier: Verify Presentation
    let timer = Instant::now();
    presentation.verify(&pres_schema, &nonce).expect("Error");
    println!(
        "{:?},{:?},{:?},{:?},{:?},6,{:?}",
        validator,
        claim,
        blind,
        statement,
        disclose,
        timer.elapsed()
    );
    // println!("Done!");
}

fn main() {
    let args: Vec<String> = env::args().collect();

    assert!(args.len() >= 2, "Usage: {} <0|1|2>", args[0]);

    match args[1].as_str() {
        // echo "validator,claim,blind,statement,disclose,phase,execution time" > output.csv
        // cargo run --release -- 0 | tail -n +$((5*5+5*7+1)) >> output.csv
        "0" => {
            // println!("validator,claim,blind,statement,disclose,phase,execution time");

            // Warm up
            for _ in 0..5 {
                schema_issue_present_verify(3, 0, 0, 3, 0);
                schema_issue_present_verify(0, 4, 1, 5, 0);
            }

            for _ in 0..args[2].parse().expect("Not a valid input") {
                // Validator
                schema_issue_present_verify(0, 0, 0, 0, 0);
                schema_issue_present_verify(1, 0, 0, 0, 0);
                schema_issue_present_verify(3, 0, 0, 0, 0);

                // Claim
                schema_issue_present_verify(0, 1, 0, 0, 0);
                schema_issue_present_verify(3, 1, 0, 0, 0);

                schema_issue_present_verify(0, 2, 0, 0, 0);
                schema_issue_present_verify(3, 2, 0, 0, 0);

                schema_issue_present_verify(0, 3, 0, 0, 0);
                schema_issue_present_verify(1, 3, 0, 0, 0);
                schema_issue_present_verify(3, 3, 0, 0, 0);

                schema_issue_present_verify(0, 4, 0, 0, 0);
                schema_issue_present_verify(3, 4, 0, 0, 0);

                // Blind
                schema_issue_present_verify(0, 1, 1, 0, 0);
                schema_issue_present_verify(3, 1, 1, 0, 0);

                schema_issue_present_verify(0, 2, 1, 0, 0);
                schema_issue_present_verify(3, 2, 1, 0, 0);

                schema_issue_present_verify(0, 3, 1, 0, 0);
                schema_issue_present_verify(1, 3, 1, 0, 0);
                schema_issue_present_verify(3, 3, 1, 0, 0);

                schema_issue_present_verify(0, 4, 1, 0, 0);
                schema_issue_present_verify(3, 4, 1, 0, 0);

                // Statement
                schema_issue_present_verify(0, 0, 0, 1, 0);
                schema_issue_present_verify(1, 0, 0, 1, 0);
                schema_issue_present_verify(3, 0, 0, 1, 0);
                schema_issue_present_verify(0, 1, 0, 1, 0);
                schema_issue_present_verify(3, 1, 0, 1, 0);
                schema_issue_present_verify(0, 2, 0, 1, 0);
                schema_issue_present_verify(3, 2, 0, 1, 0);
                schema_issue_present_verify(0, 3, 0, 1, 0);
                schema_issue_present_verify(1, 3, 0, 1, 0);
                schema_issue_present_verify(3, 3, 0, 1, 0);
                schema_issue_present_verify(0, 4, 0, 1, 0);
                schema_issue_present_verify(3, 4, 0, 1, 0);
                schema_issue_present_verify(0, 1, 1, 1, 0);
                schema_issue_present_verify(3, 1, 1, 1, 0);
                schema_issue_present_verify(0, 2, 1, 1, 0);
                schema_issue_present_verify(3, 2, 1, 1, 0);
                schema_issue_present_verify(0, 3, 1, 1, 0);
                schema_issue_present_verify(1, 3, 1, 1, 0);
                schema_issue_present_verify(3, 3, 1, 1, 0);
                schema_issue_present_verify(0, 4, 1, 1, 0);
                schema_issue_present_verify(3, 4, 1, 1, 0);

                schema_issue_present_verify(0, 1, 0, 2, 0);
                schema_issue_present_verify(3, 1, 0, 2, 0);
                schema_issue_present_verify(0, 1, 1, 2, 0);
                schema_issue_present_verify(3, 1, 1, 2, 0);

                schema_issue_present_verify(0, 0, 0, 3, 0);
                schema_issue_present_verify(1, 0, 0, 3, 0);
                schema_issue_present_verify(3, 0, 0, 3, 0);
                schema_issue_present_verify(0, 1, 0, 3, 0);
                schema_issue_present_verify(3, 1, 0, 3, 0);
                schema_issue_present_verify(0, 2, 0, 3, 0);
                schema_issue_present_verify(3, 2, 0, 3, 0);
                schema_issue_present_verify(0, 3, 0, 3, 0);
                schema_issue_present_verify(1, 3, 0, 3, 0);
                schema_issue_present_verify(3, 3, 0, 3, 0);
                schema_issue_present_verify(0, 4, 0, 3, 0);
                schema_issue_present_verify(3, 4, 0, 3, 0);
                schema_issue_present_verify(0, 1, 1, 3, 0);
                schema_issue_present_verify(3, 1, 1, 3, 0);
                schema_issue_present_verify(0, 2, 1, 3, 0);
                schema_issue_present_verify(3, 2, 1, 3, 0);
                schema_issue_present_verify(0, 3, 1, 3, 0);
                schema_issue_present_verify(1, 3, 1, 3, 0);
                schema_issue_present_verify(3, 3, 1, 3, 0);
                schema_issue_present_verify(0, 4, 1, 3, 0);
                schema_issue_present_verify(3, 4, 1, 3, 0);

                schema_issue_present_verify(0, 0, 0, 4, 0);
                schema_issue_present_verify(1, 0, 0, 4, 0);
                schema_issue_present_verify(3, 0, 0, 4, 0);
                schema_issue_present_verify(0, 1, 0, 4, 0);
                schema_issue_present_verify(3, 1, 0, 4, 0);
                schema_issue_present_verify(0, 2, 0, 4, 0);
                schema_issue_present_verify(3, 2, 0, 4, 0);
                schema_issue_present_verify(0, 3, 0, 4, 0);
                schema_issue_present_verify(1, 3, 0, 4, 0);
                schema_issue_present_verify(3, 3, 0, 4, 0);
                schema_issue_present_verify(0, 4, 0, 4, 0);
                schema_issue_present_verify(3, 4, 0, 4, 0);
                schema_issue_present_verify(0, 1, 1, 4, 0);
                schema_issue_present_verify(3, 1, 1, 4, 0);
                schema_issue_present_verify(0, 2, 1, 4, 0);
                schema_issue_present_verify(3, 2, 1, 4, 0);
                schema_issue_present_verify(0, 3, 1, 4, 0);
                schema_issue_present_verify(1, 3, 1, 4, 0);
                schema_issue_present_verify(3, 3, 1, 4, 0);
                schema_issue_present_verify(0, 4, 1, 4, 0);
                schema_issue_present_verify(3, 4, 1, 4, 0);

                schema_issue_present_verify(0, 0, 0, 5, 0);
                schema_issue_present_verify(1, 0, 0, 5, 0);
                schema_issue_present_verify(3, 0, 0, 5, 0);
                schema_issue_present_verify(0, 1, 0, 5, 0);
                schema_issue_present_verify(3, 1, 0, 5, 0);
                schema_issue_present_verify(0, 2, 0, 5, 0);
                schema_issue_present_verify(3, 2, 0, 5, 0);
                schema_issue_present_verify(0, 3, 0, 5, 0);
                schema_issue_present_verify(1, 3, 0, 5, 0);
                schema_issue_present_verify(3, 3, 0, 5, 0);
                schema_issue_present_verify(0, 4, 0, 5, 0);
                schema_issue_present_verify(3, 4, 0, 5, 0);
                schema_issue_present_verify(0, 1, 1, 5, 0);
                schema_issue_present_verify(3, 1, 1, 5, 0);
                schema_issue_present_verify(0, 2, 1, 5, 0);
                schema_issue_present_verify(3, 2, 1, 5, 0);
                schema_issue_present_verify(0, 3, 1, 5, 0);
                schema_issue_present_verify(1, 3, 1, 5, 0);
                schema_issue_present_verify(3, 3, 1, 5, 0);
                schema_issue_present_verify(0, 4, 1, 5, 0);
                schema_issue_present_verify(3, 4, 1, 5, 0);

                schema_issue_present_verify(0, 0, 0, 6, 0);
                schema_issue_present_verify(1, 0, 0, 6, 0);
                schema_issue_present_verify(3, 0, 0, 6, 0);
                schema_issue_present_verify(0, 1, 0, 6, 0);
                schema_issue_present_verify(3, 1, 0, 6, 0);
                schema_issue_present_verify(0, 2, 0, 6, 0);
                schema_issue_present_verify(3, 2, 0, 6, 0);
                schema_issue_present_verify(0, 3, 0, 6, 0);
                schema_issue_present_verify(1, 3, 0, 6, 0);
                schema_issue_present_verify(3, 3, 0, 6, 0);
                schema_issue_present_verify(0, 4, 0, 6, 0);
                schema_issue_present_verify(3, 4, 0, 6, 0);
                schema_issue_present_verify(0, 1, 1, 6, 0);
                schema_issue_present_verify(3, 1, 1, 6, 0);
                schema_issue_present_verify(0, 2, 1, 6, 0);
                schema_issue_present_verify(3, 2, 1, 6, 0);
                schema_issue_present_verify(0, 3, 1, 6, 0);
                schema_issue_present_verify(1, 3, 1, 6, 0);
                schema_issue_present_verify(3, 3, 1, 6, 0);
                schema_issue_present_verify(0, 4, 1, 6, 0);
                schema_issue_present_verify(3, 4, 1, 6, 0);

                // Disclose
                schema_issue_present_verify(0, 0, 0, 0, 1);
                schema_issue_present_verify(1, 0, 0, 0, 1);
                schema_issue_present_verify(3, 0, 0, 0, 1);
                schema_issue_present_verify(0, 1, 0, 0, 1);
                schema_issue_present_verify(3, 1, 0, 0, 1);
                schema_issue_present_verify(0, 2, 0, 0, 1);
                schema_issue_present_verify(3, 2, 0, 0, 1);
                schema_issue_present_verify(0, 3, 0, 0, 1);
                schema_issue_present_verify(1, 3, 0, 0, 1);
                schema_issue_present_verify(3, 3, 0, 0, 1);
                schema_issue_present_verify(0, 4, 0, 0, 1);
                schema_issue_present_verify(3, 4, 0, 0, 1);
                schema_issue_present_verify(0, 1, 1, 0, 1);
                schema_issue_present_verify(3, 1, 1, 0, 1);
                schema_issue_present_verify(0, 2, 1, 0, 1);
                schema_issue_present_verify(3, 2, 1, 0, 1);
                schema_issue_present_verify(0, 3, 1, 0, 1);
                schema_issue_present_verify(1, 3, 1, 0, 1);
                schema_issue_present_verify(3, 3, 1, 0, 1);
                schema_issue_present_verify(0, 4, 1, 0, 1);
                schema_issue_present_verify(3, 4, 1, 0, 1);
            }
        }
        // echo "validator,claim,blind,statement,disclose,claim size,phase,execution time" > output.csv
        // cargo run --release -- 1 | tail -n +$((5*10+1)) >> output.csv
        "1" => {
            // Warm
            for _ in 0..10 {
                performance_claim_size(1_000_000);
            }

            // println!("validator,claim,blind,statement,disclose,claim size,phase,execution time");
            for size in (1_000..1_000_001_000).step_by(10_000_000) {
                performance_claim_size(size);
            }
        }
        // echo "validator,claim,blind,statement,disclose,claim count,phase,execution time" > output.csv
        // cargo run --release -- 2 | tail -n +$((5*10+1)) >> output.csv
        "2" => {
            // Warm up
            for _ in 0..10 {
                performance_claim_count(64);
            }

            // println!("validator,claim,blind,statement,disclose,claim count,phase,execution time");
            for count in (1..128).step_by(1) {
                performance_claim_count(count);
            }
        }
        _ => {}
    }
}
