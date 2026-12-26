//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Registered mechanism id → `CKM_*` display name.
//!
//! The table below is generated from the `// CKM_*` comments on
//! `PKCS11_3_2_OFFICIAL_MECHANISMS` in the `pkcs11-types` crate
//! (`crates/types/src/mechanism_official.rs` at the pinned rev):
//! every official id maps to its header name, sorted by id. No
//! hand-written literals: re-run the generator (see the S1 report)
//! when the pin moves. Listed vendor ids from the display-only
//! table (`vendor_mechanisms::VENDOR_MECHANISMS`: NSS `CKM_NSS_*`
//! plus the AWS CloudHSM `CKM_CLOUDHSM_*`, Yubico `CKM_YUBICO_*`
//! and Thales Luna key-creation/derivation/wrap ids) resolve
//! through the fallthrough below. For values admitted through a
//! manifest/confirmed slot, naming never affects counts,
//! publication or row presence; through a standard-layout-only
//! slot, resolution through this registry is the publication gate
//! (controller ruling 2026-11-11 clause 2). Every other id outside those two
//! lists — vendor ids (`>= 0x8000_0000`) and unregistered ids —
//! has no name and renders with its exact number (see
//! [`mechanism_label`]), never guessed.

/// Official `CKM_*` name for a standard mechanism id, or `None` when
/// the id is vendor-defined or otherwise unknown. The caller renders
/// `None` through [`mechanism_label`], never by guessing a name.
///
/// This is the table-free lookup: what [`mechanism_name`] resolves
/// without the display-only vendor table. The invariance tests render
/// the same capture through both and require identical counts and ids.
pub(crate) fn official_mechanism_name(id: u64) -> Option<&'static str> {
    match id {
        0x00000000 => Some("CKM_RSA_PKCS_KEY_PAIR_GEN"),
        0x00000001 => Some("CKM_RSA_PKCS"),
        0x00000002 => Some("CKM_RSA_9796"),
        0x00000003 => Some("CKM_RSA_X_509"),
        0x00000004 => Some("CKM_MD2_RSA_PKCS"),
        0x00000005 => Some("CKM_MD5_RSA_PKCS"),
        0x00000006 => Some("CKM_SHA1_RSA_PKCS"),
        0x00000007 => Some("CKM_RIPEMD128_RSA_PKCS"),
        0x00000008 => Some("CKM_RIPEMD160_RSA_PKCS"),
        0x00000009 => Some("CKM_RSA_PKCS_OAEP"),
        0x0000000A => Some("CKM_RSA_X9_31_KEY_PAIR_GEN"),
        0x0000000B => Some("CKM_RSA_X9_31"),
        0x0000000C => Some("CKM_SHA1_RSA_X9_31"),
        0x0000000D => Some("CKM_RSA_PKCS_PSS"),
        0x0000000E => Some("CKM_SHA1_RSA_PKCS_PSS"),
        0x0000000F => Some("CKM_ML_KEM_KEY_PAIR_GEN"),
        0x00000010 => Some("CKM_DSA_KEY_PAIR_GEN"),
        0x00000011 => Some("CKM_DSA"),
        0x00000012 => Some("CKM_DSA_SHA1"),
        0x00000013 => Some("CKM_DSA_SHA224"),
        0x00000014 => Some("CKM_DSA_SHA256"),
        0x00000015 => Some("CKM_DSA_SHA384"),
        0x00000016 => Some("CKM_DSA_SHA512"),
        0x00000017 => Some("CKM_ML_KEM"),
        0x00000018 => Some("CKM_DSA_SHA3_224"),
        0x00000019 => Some("CKM_DSA_SHA3_256"),
        0x0000001A => Some("CKM_DSA_SHA3_384"),
        0x0000001B => Some("CKM_DSA_SHA3_512"),
        0x0000001C => Some("CKM_ML_DSA_KEY_PAIR_GEN"),
        0x0000001D => Some("CKM_ML_DSA"),
        0x0000001F => Some("CKM_HASH_ML_DSA"),
        0x00000020 => Some("CKM_DH_PKCS_KEY_PAIR_GEN"),
        0x00000021 => Some("CKM_DH_PKCS_DERIVE"),
        0x00000023 => Some("CKM_HASH_ML_DSA_SHA224"),
        0x00000024 => Some("CKM_HASH_ML_DSA_SHA256"),
        0x00000025 => Some("CKM_HASH_ML_DSA_SHA384"),
        0x00000026 => Some("CKM_HASH_ML_DSA_SHA512"),
        0x00000027 => Some("CKM_HASH_ML_DSA_SHA3_224"),
        0x00000028 => Some("CKM_HASH_ML_DSA_SHA3_256"),
        0x00000029 => Some("CKM_HASH_ML_DSA_SHA3_384"),
        0x0000002A => Some("CKM_HASH_ML_DSA_SHA3_512"),
        0x0000002B => Some("CKM_HASH_ML_DSA_SHAKE128"),
        0x0000002C => Some("CKM_HASH_ML_DSA_SHAKE256"),
        0x0000002D => Some("CKM_SLH_DSA_KEY_PAIR_GEN"),
        0x0000002E => Some("CKM_SLH_DSA"),
        0x00000030 => Some("CKM_X9_42_DH_KEY_PAIR_GEN"),
        0x00000031 => Some("CKM_X9_42_DH_DERIVE"),
        0x00000032 => Some("CKM_X9_42_DH_HYBRID_DERIVE"),
        0x00000033 => Some("CKM_X9_42_MQV_DERIVE"),
        0x00000034 => Some("CKM_HASH_SLH_DSA"),
        0x00000036 => Some("CKM_HASH_SLH_DSA_SHA224"),
        0x00000037 => Some("CKM_HASH_SLH_DSA_SHA256"),
        0x00000038 => Some("CKM_HASH_SLH_DSA_SHA384"),
        0x00000039 => Some("CKM_HASH_SLH_DSA_SHA512"),
        0x0000003A => Some("CKM_HASH_SLH_DSA_SHA3_224"),
        0x0000003B => Some("CKM_HASH_SLH_DSA_SHA3_256"),
        0x0000003C => Some("CKM_HASH_SLH_DSA_SHA3_384"),
        0x0000003D => Some("CKM_HASH_SLH_DSA_SHA3_512"),
        0x0000003E => Some("CKM_HASH_SLH_DSA_SHAKE128"),
        0x0000003F => Some("CKM_HASH_SLH_DSA_SHAKE256"),
        0x00000040 => Some("CKM_SHA256_RSA_PKCS"),
        0x00000041 => Some("CKM_SHA384_RSA_PKCS"),
        0x00000042 => Some("CKM_SHA512_RSA_PKCS"),
        0x00000043 => Some("CKM_SHA256_RSA_PKCS_PSS"),
        0x00000044 => Some("CKM_SHA384_RSA_PKCS_PSS"),
        0x00000045 => Some("CKM_SHA512_RSA_PKCS_PSS"),
        0x00000046 => Some("CKM_SHA224_RSA_PKCS"),
        0x00000047 => Some("CKM_SHA224_RSA_PKCS_PSS"),
        0x00000048 => Some("CKM_SHA512_224"),
        0x00000049 => Some("CKM_SHA512_224_HMAC"),
        0x0000004A => Some("CKM_SHA512_224_HMAC_GENERAL"),
        0x0000004B => Some("CKM_SHA512_224_KEY_DERIVATION"),
        0x0000004C => Some("CKM_SHA512_256"),
        0x0000004D => Some("CKM_SHA512_256_HMAC"),
        0x0000004E => Some("CKM_SHA512_256_HMAC_GENERAL"),
        0x0000004F => Some("CKM_SHA512_256_KEY_DERIVATION"),
        0x00000050 => Some("CKM_SHA512_T"),
        0x00000051 => Some("CKM_SHA512_T_HMAC"),
        0x00000052 => Some("CKM_SHA512_T_HMAC_GENERAL"),
        0x00000053 => Some("CKM_SHA512_T_KEY_DERIVATION"),
        0x00000056 => Some("CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE"),
        0x00000057 => Some("CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH"),
        0x00000060 => Some("CKM_SHA3_256_RSA_PKCS"),
        0x00000061 => Some("CKM_SHA3_384_RSA_PKCS"),
        0x00000062 => Some("CKM_SHA3_512_RSA_PKCS"),
        0x00000063 => Some("CKM_SHA3_256_RSA_PKCS_PSS"),
        0x00000064 => Some("CKM_SHA3_384_RSA_PKCS_PSS"),
        0x00000065 => Some("CKM_SHA3_512_RSA_PKCS_PSS"),
        0x00000066 => Some("CKM_SHA3_224_RSA_PKCS"),
        0x00000067 => Some("CKM_SHA3_224_RSA_PKCS_PSS"),
        0x00000100 => Some("CKM_RC2_KEY_GEN"),
        0x00000101 => Some("CKM_RC2_ECB"),
        0x00000102 => Some("CKM_RC2_CBC"),
        0x00000103 => Some("CKM_RC2_MAC"),
        0x00000104 => Some("CKM_RC2_MAC_GENERAL"),
        0x00000105 => Some("CKM_RC2_CBC_PAD"),
        0x00000110 => Some("CKM_RC4_KEY_GEN"),
        0x00000111 => Some("CKM_RC4"),
        0x00000120 => Some("CKM_DES_KEY_GEN"),
        0x00000121 => Some("CKM_DES_ECB"),
        0x00000122 => Some("CKM_DES_CBC"),
        0x00000123 => Some("CKM_DES_MAC"),
        0x00000124 => Some("CKM_DES_MAC_GENERAL"),
        0x00000125 => Some("CKM_DES_CBC_PAD"),
        0x00000130 => Some("CKM_DES2_KEY_GEN"),
        0x00000131 => Some("CKM_DES3_KEY_GEN"),
        0x00000132 => Some("CKM_DES3_ECB"),
        0x00000133 => Some("CKM_DES3_CBC"),
        0x00000134 => Some("CKM_DES3_MAC"),
        0x00000135 => Some("CKM_DES3_MAC_GENERAL"),
        0x00000136 => Some("CKM_DES3_CBC_PAD"),
        0x00000137 => Some("CKM_DES3_CMAC_GENERAL"),
        0x00000138 => Some("CKM_DES3_CMAC"),
        0x00000140 => Some("CKM_CDMF_KEY_GEN"),
        0x00000141 => Some("CKM_CDMF_ECB"),
        0x00000142 => Some("CKM_CDMF_CBC"),
        0x00000143 => Some("CKM_CDMF_MAC"),
        0x00000144 => Some("CKM_CDMF_MAC_GENERAL"),
        0x00000145 => Some("CKM_CDMF_CBC_PAD"),
        0x00000150 => Some("CKM_DES_OFB64"),
        0x00000151 => Some("CKM_DES_OFB8"),
        0x00000152 => Some("CKM_DES_CFB64"),
        0x00000153 => Some("CKM_DES_CFB8"),
        0x00000200 => Some("CKM_MD2"),
        0x00000201 => Some("CKM_MD2_HMAC"),
        0x00000202 => Some("CKM_MD2_HMAC_GENERAL"),
        0x00000210 => Some("CKM_MD5"),
        0x00000211 => Some("CKM_MD5_HMAC"),
        0x00000212 => Some("CKM_MD5_HMAC_GENERAL"),
        0x00000220 => Some("CKM_SHA_1"),
        0x00000221 => Some("CKM_SHA_1_HMAC"),
        0x00000222 => Some("CKM_SHA_1_HMAC_GENERAL"),
        0x00000230 => Some("CKM_RIPEMD128"),
        0x00000231 => Some("CKM_RIPEMD128_HMAC"),
        0x00000232 => Some("CKM_RIPEMD128_HMAC_GENERAL"),
        0x00000240 => Some("CKM_RIPEMD160"),
        0x00000241 => Some("CKM_RIPEMD160_HMAC"),
        0x00000242 => Some("CKM_RIPEMD160_HMAC_GENERAL"),
        0x00000250 => Some("CKM_SHA256"),
        0x00000251 => Some("CKM_SHA256_HMAC"),
        0x00000252 => Some("CKM_SHA256_HMAC_GENERAL"),
        0x00000255 => Some("CKM_SHA224"),
        0x00000256 => Some("CKM_SHA224_HMAC"),
        0x00000257 => Some("CKM_SHA224_HMAC_GENERAL"),
        0x00000260 => Some("CKM_SHA384"),
        0x00000261 => Some("CKM_SHA384_HMAC"),
        0x00000262 => Some("CKM_SHA384_HMAC_GENERAL"),
        0x00000270 => Some("CKM_SHA512"),
        0x00000271 => Some("CKM_SHA512_HMAC"),
        0x00000272 => Some("CKM_SHA512_HMAC_GENERAL"),
        0x00000280 => Some("CKM_SECURID_KEY_GEN"),
        0x00000282 => Some("CKM_SECURID"),
        0x00000290 => Some("CKM_HOTP_KEY_GEN"),
        0x00000291 => Some("CKM_HOTP"),
        0x000002A0 => Some("CKM_ACTI"),
        0x000002A1 => Some("CKM_ACTI_KEY_GEN"),
        0x000002B0 => Some("CKM_SHA3_256"),
        0x000002B1 => Some("CKM_SHA3_256_HMAC"),
        0x000002B2 => Some("CKM_SHA3_256_HMAC_GENERAL"),
        0x000002B3 => Some("CKM_SHA3_256_KEY_GEN"),
        0x000002B5 => Some("CKM_SHA3_224"),
        0x000002B6 => Some("CKM_SHA3_224_HMAC"),
        0x000002B7 => Some("CKM_SHA3_224_HMAC_GENERAL"),
        0x000002B8 => Some("CKM_SHA3_224_KEY_GEN"),
        0x000002C0 => Some("CKM_SHA3_384"),
        0x000002C1 => Some("CKM_SHA3_384_HMAC"),
        0x000002C2 => Some("CKM_SHA3_384_HMAC_GENERAL"),
        0x000002C3 => Some("CKM_SHA3_384_KEY_GEN"),
        0x000002D0 => Some("CKM_SHA3_512"),
        0x000002D1 => Some("CKM_SHA3_512_HMAC"),
        0x000002D2 => Some("CKM_SHA3_512_HMAC_GENERAL"),
        0x000002D3 => Some("CKM_SHA3_512_KEY_GEN"),
        0x00000300 => Some("CKM_CAST_KEY_GEN"),
        0x00000301 => Some("CKM_CAST_ECB"),
        0x00000302 => Some("CKM_CAST_CBC"),
        0x00000303 => Some("CKM_CAST_MAC"),
        0x00000304 => Some("CKM_CAST_MAC_GENERAL"),
        0x00000305 => Some("CKM_CAST_CBC_PAD"),
        0x00000310 => Some("CKM_CAST3_KEY_GEN"),
        0x00000311 => Some("CKM_CAST3_ECB"),
        0x00000312 => Some("CKM_CAST3_CBC"),
        0x00000313 => Some("CKM_CAST3_MAC"),
        0x00000314 => Some("CKM_CAST3_MAC_GENERAL"),
        0x00000315 => Some("CKM_CAST3_CBC_PAD"),
        0x00000320 => Some("CKM_CAST128_KEY_GEN"),
        0x00000321 => Some("CKM_CAST128_ECB"),
        0x00000322 => Some("CKM_CAST128_CBC"),
        0x00000323 => Some("CKM_CAST128_MAC"),
        0x00000324 => Some("CKM_CAST128_MAC_GENERAL"),
        0x00000325 => Some("CKM_CAST128_CBC_PAD"),
        0x00000330 => Some("CKM_RC5_KEY_GEN"),
        0x00000331 => Some("CKM_RC5_ECB"),
        0x00000332 => Some("CKM_RC5_CBC"),
        0x00000333 => Some("CKM_RC5_MAC"),
        0x00000334 => Some("CKM_RC5_MAC_GENERAL"),
        0x00000335 => Some("CKM_RC5_CBC_PAD"),
        0x00000340 => Some("CKM_IDEA_KEY_GEN"),
        0x00000341 => Some("CKM_IDEA_ECB"),
        0x00000342 => Some("CKM_IDEA_CBC"),
        0x00000343 => Some("CKM_IDEA_MAC"),
        0x00000344 => Some("CKM_IDEA_MAC_GENERAL"),
        0x00000345 => Some("CKM_IDEA_CBC_PAD"),
        0x00000350 => Some("CKM_GENERIC_SECRET_KEY_GEN"),
        0x00000360 => Some("CKM_CONCATENATE_BASE_AND_KEY"),
        0x00000362 => Some("CKM_CONCATENATE_BASE_AND_DATA"),
        0x00000363 => Some("CKM_CONCATENATE_DATA_AND_BASE"),
        0x00000364 => Some("CKM_XOR_BASE_AND_DATA"),
        0x00000365 => Some("CKM_EXTRACT_KEY_FROM_KEY"),
        0x00000370 => Some("CKM_SSL3_PRE_MASTER_KEY_GEN"),
        0x00000371 => Some("CKM_SSL3_MASTER_KEY_DERIVE"),
        0x00000372 => Some("CKM_SSL3_KEY_AND_MAC_DERIVE"),
        0x00000373 => Some("CKM_SSL3_MASTER_KEY_DERIVE_DH"),
        0x00000374 => Some("CKM_TLS_PRE_MASTER_KEY_GEN"),
        0x00000375 => Some("CKM_TLS_MASTER_KEY_DERIVE"),
        0x00000376 => Some("CKM_TLS_KEY_AND_MAC_DERIVE"),
        0x00000377 => Some("CKM_TLS_MASTER_KEY_DERIVE_DH"),
        0x00000378 => Some("CKM_TLS_PRF"),
        0x00000380 => Some("CKM_SSL3_MD5_MAC"),
        0x00000381 => Some("CKM_SSL3_SHA1_MAC"),
        0x00000390 => Some("CKM_MD5_KEY_DERIVATION"),
        0x00000391 => Some("CKM_MD2_KEY_DERIVATION"),
        0x00000392 => Some("CKM_SHA1_KEY_DERIVATION"),
        0x00000393 => Some("CKM_SHA256_KEY_DERIVATION"),
        0x00000394 => Some("CKM_SHA384_KEY_DERIVATION"),
        0x00000395 => Some("CKM_SHA512_KEY_DERIVATION"),
        0x00000396 => Some("CKM_SHA224_KEY_DERIVATION"),
        0x00000397 => Some("CKM_SHA3_256_KEY_DERIVATION"),
        0x00000398 => Some("CKM_SHA3_224_KEY_DERIVATION"),
        0x00000399 => Some("CKM_SHA3_384_KEY_DERIVATION"),
        0x0000039A => Some("CKM_SHA3_512_KEY_DERIVATION"),
        0x0000039B => Some("CKM_SHAKE_128_KEY_DERIVATION"),
        0x0000039C => Some("CKM_SHAKE_256_KEY_DERIVATION"),
        0x000003A0 => Some("CKM_PBE_MD2_DES_CBC"),
        0x000003A1 => Some("CKM_PBE_MD5_DES_CBC"),
        0x000003A2 => Some("CKM_PBE_MD5_CAST_CBC"),
        0x000003A3 => Some("CKM_PBE_MD5_CAST3_CBC"),
        0x000003A4 => Some("CKM_PBE_MD5_CAST128_CBC"),
        0x000003A5 => Some("CKM_PBE_SHA1_CAST128_CBC"),
        0x000003A6 => Some("CKM_PBE_SHA1_RC4_128"),
        0x000003A7 => Some("CKM_PBE_SHA1_RC4_40"),
        0x000003A8 => Some("CKM_PBE_SHA1_DES3_EDE_CBC"),
        0x000003A9 => Some("CKM_PBE_SHA1_DES2_EDE_CBC"),
        0x000003AA => Some("CKM_PBE_SHA1_RC2_128_CBC"),
        0x000003AB => Some("CKM_PBE_SHA1_RC2_40_CBC"),
        0x000003AC => Some("CKM_SP800_108_COUNTER_KDF"),
        0x000003AD => Some("CKM_SP800_108_FEEDBACK_KDF"),
        0x000003AE => Some("CKM_SP800_108_DOUBLE_PIPELINE_KDF"),
        0x000003B0 => Some("CKM_PKCS5_PBKD2"),
        0x000003C0 => Some("CKM_PBA_SHA1_WITH_SHA1_HMAC"),
        0x000003D0 => Some("CKM_WTLS_PRE_MASTER_KEY_GEN"),
        0x000003D1 => Some("CKM_WTLS_MASTER_KEY_DERIVE"),
        0x000003D2 => Some("CKM_WTLS_MASTER_KEY_DERIVE_DH_ECC"),
        0x000003D3 => Some("CKM_WTLS_PRF"),
        0x000003D4 => Some("CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE"),
        0x000003D5 => Some("CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE"),
        0x000003D6 => Some("CKM_TLS10_MAC_SERVER"),
        0x000003D7 => Some("CKM_TLS10_MAC_CLIENT"),
        0x000003D8 => Some("CKM_TLS12_MAC"),
        0x000003D9 => Some("CKM_TLS12_KDF"),
        0x000003E0 => Some("CKM_TLS12_MASTER_KEY_DERIVE"),
        0x000003E1 => Some("CKM_TLS12_KEY_AND_MAC_DERIVE"),
        0x000003E2 => Some("CKM_TLS12_MASTER_KEY_DERIVE_DH"),
        0x000003E3 => Some("CKM_TLS12_KEY_SAFE_DERIVE"),
        0x000003E4 => Some("CKM_TLS_MAC"),
        0x000003E5 => Some("CKM_TLS_KDF"),
        0x00000400 => Some("CKM_KEY_WRAP_LYNKS"),
        0x00000401 => Some("CKM_KEY_WRAP_SET_OAEP"),
        0x00000500 => Some("CKM_CMS_SIG"),
        0x00000510 => Some("CKM_KIP_DERIVE"),
        0x00000511 => Some("CKM_KIP_WRAP"),
        0x00000512 => Some("CKM_KIP_MAC"),
        0x00000550 => Some("CKM_CAMELLIA_KEY_GEN"),
        0x00000551 => Some("CKM_CAMELLIA_ECB"),
        0x00000552 => Some("CKM_CAMELLIA_CBC"),
        0x00000553 => Some("CKM_CAMELLIA_MAC"),
        0x00000554 => Some("CKM_CAMELLIA_MAC_GENERAL"),
        0x00000555 => Some("CKM_CAMELLIA_CBC_PAD"),
        0x00000556 => Some("CKM_CAMELLIA_ECB_ENCRYPT_DATA"),
        0x00000557 => Some("CKM_CAMELLIA_CBC_ENCRYPT_DATA"),
        0x00000558 => Some("CKM_CAMELLIA_CTR"),
        0x00000560 => Some("CKM_ARIA_KEY_GEN"),
        0x00000561 => Some("CKM_ARIA_ECB"),
        0x00000562 => Some("CKM_ARIA_CBC"),
        0x00000563 => Some("CKM_ARIA_MAC"),
        0x00000564 => Some("CKM_ARIA_MAC_GENERAL"),
        0x00000565 => Some("CKM_ARIA_CBC_PAD"),
        0x00000566 => Some("CKM_ARIA_ECB_ENCRYPT_DATA"),
        0x00000567 => Some("CKM_ARIA_CBC_ENCRYPT_DATA"),
        0x00000650 => Some("CKM_SEED_KEY_GEN"),
        0x00000651 => Some("CKM_SEED_ECB"),
        0x00000652 => Some("CKM_SEED_CBC"),
        0x00000653 => Some("CKM_SEED_MAC"),
        0x00000654 => Some("CKM_SEED_MAC_GENERAL"),
        0x00000655 => Some("CKM_SEED_CBC_PAD"),
        0x00000656 => Some("CKM_SEED_ECB_ENCRYPT_DATA"),
        0x00000657 => Some("CKM_SEED_CBC_ENCRYPT_DATA"),
        0x00001000 => Some("CKM_SKIPJACK_KEY_GEN"),
        0x00001001 => Some("CKM_SKIPJACK_ECB64"),
        0x00001002 => Some("CKM_SKIPJACK_CBC64"),
        0x00001003 => Some("CKM_SKIPJACK_OFB64"),
        0x00001004 => Some("CKM_SKIPJACK_CFB64"),
        0x00001005 => Some("CKM_SKIPJACK_CFB32"),
        0x00001006 => Some("CKM_SKIPJACK_CFB16"),
        0x00001007 => Some("CKM_SKIPJACK_CFB8"),
        0x00001008 => Some("CKM_SKIPJACK_WRAP"),
        0x00001009 => Some("CKM_SKIPJACK_PRIVATE_WRAP"),
        0x0000100A => Some("CKM_SKIPJACK_RELAYX"),
        0x00001010 => Some("CKM_KEA_KEY_PAIR_GEN"),
        0x00001011 => Some("CKM_KEA_KEY_DERIVE"),
        0x00001012 => Some("CKM_KEA_DERIVE"),
        0x00001020 => Some("CKM_FORTEZZA_TIMESTAMP"),
        0x00001030 => Some("CKM_BATON_KEY_GEN"),
        0x00001031 => Some("CKM_BATON_ECB128"),
        0x00001032 => Some("CKM_BATON_ECB96"),
        0x00001033 => Some("CKM_BATON_CBC128"),
        0x00001034 => Some("CKM_BATON_COUNTER"),
        0x00001035 => Some("CKM_BATON_SHUFFLE"),
        0x00001036 => Some("CKM_BATON_WRAP"),
        0x00001040 => Some("CKM_EC_KEY_PAIR_GEN"),
        0x00001041 => Some("CKM_ECDSA"),
        0x00001042 => Some("CKM_ECDSA_SHA1"),
        0x00001043 => Some("CKM_ECDSA_SHA224"),
        0x00001044 => Some("CKM_ECDSA_SHA256"),
        0x00001045 => Some("CKM_ECDSA_SHA384"),
        0x00001046 => Some("CKM_ECDSA_SHA512"),
        0x00001047 => Some("CKM_ECDSA_SHA3_224"),
        0x00001048 => Some("CKM_ECDSA_SHA3_256"),
        0x00001049 => Some("CKM_ECDSA_SHA3_384"),
        0x0000104A => Some("CKM_ECDSA_SHA3_512"),
        0x00001050 => Some("CKM_ECDH1_DERIVE"),
        0x00001051 => Some("CKM_ECDH1_COFACTOR_DERIVE"),
        0x00001052 => Some("CKM_ECMQV_DERIVE"),
        0x00001053 => Some("CKM_ECDH_AES_KEY_WRAP"),
        0x00001054 => Some("CKM_RSA_AES_KEY_WRAP"),
        0x00001055 => Some("CKM_EC_EDWARDS_KEY_PAIR_GEN"),
        0x00001056 => Some("CKM_EC_MONTGOMERY_KEY_PAIR_GEN"),
        0x00001057 => Some("CKM_EDDSA"),
        0x00001060 => Some("CKM_JUNIPER_KEY_GEN"),
        0x00001061 => Some("CKM_JUNIPER_ECB128"),
        0x00001062 => Some("CKM_JUNIPER_CBC128"),
        0x00001063 => Some("CKM_JUNIPER_COUNTER"),
        0x00001064 => Some("CKM_JUNIPER_SHUFFLE"),
        0x00001065 => Some("CKM_JUNIPER_WRAP"),
        0x00001070 => Some("CKM_FASTHASH"),
        0x00001071 => Some("CKM_AES_XTS"),
        0x00001072 => Some("CKM_AES_XTS_KEY_GEN"),
        0x00001080 => Some("CKM_AES_KEY_GEN"),
        0x00001081 => Some("CKM_AES_ECB"),
        0x00001082 => Some("CKM_AES_CBC"),
        0x00001083 => Some("CKM_AES_MAC"),
        0x00001084 => Some("CKM_AES_MAC_GENERAL"),
        0x00001085 => Some("CKM_AES_CBC_PAD"),
        0x00001086 => Some("CKM_AES_CTR"),
        0x00001087 => Some("CKM_AES_GCM"),
        0x00001088 => Some("CKM_AES_CCM"),
        0x00001089 => Some("CKM_AES_CTS"),
        0x0000108A => Some("CKM_AES_CMAC"),
        0x0000108B => Some("CKM_AES_CMAC_GENERAL"),
        0x0000108C => Some("CKM_AES_XCBC_MAC"),
        0x0000108D => Some("CKM_AES_XCBC_MAC_96"),
        0x0000108E => Some("CKM_AES_GMAC"),
        0x00001090 => Some("CKM_BLOWFISH_KEY_GEN"),
        0x00001091 => Some("CKM_BLOWFISH_CBC"),
        0x00001092 => Some("CKM_TWOFISH_KEY_GEN"),
        0x00001093 => Some("CKM_TWOFISH_CBC"),
        0x00001094 => Some("CKM_BLOWFISH_CBC_PAD"),
        0x00001095 => Some("CKM_TWOFISH_CBC_PAD"),
        0x00001100 => Some("CKM_DES_ECB_ENCRYPT_DATA"),
        0x00001101 => Some("CKM_DES_CBC_ENCRYPT_DATA"),
        0x00001102 => Some("CKM_DES3_ECB_ENCRYPT_DATA"),
        0x00001103 => Some("CKM_DES3_CBC_ENCRYPT_DATA"),
        0x00001104 => Some("CKM_AES_ECB_ENCRYPT_DATA"),
        0x00001105 => Some("CKM_AES_CBC_ENCRYPT_DATA"),
        0x00001200 => Some("CKM_GOSTR3410_KEY_PAIR_GEN"),
        0x00001201 => Some("CKM_GOSTR3410"),
        0x00001202 => Some("CKM_GOSTR3410_WITH_GOSTR3411"),
        0x00001203 => Some("CKM_GOSTR3410_KEY_WRAP"),
        0x00001204 => Some("CKM_GOSTR3410_DERIVE"),
        0x00001210 => Some("CKM_GOSTR3411"),
        0x00001211 => Some("CKM_GOSTR3411_HMAC"),
        0x00001220 => Some("CKM_GOST28147_KEY_GEN"),
        0x00001221 => Some("CKM_GOST28147_ECB"),
        0x00001222 => Some("CKM_GOST28147"),
        0x00001223 => Some("CKM_GOST28147_MAC"),
        0x00001224 => Some("CKM_GOST28147_KEY_WRAP"),
        0x00001225 => Some("CKM_CHACHA20_KEY_GEN"),
        0x00001226 => Some("CKM_CHACHA20"),
        0x00001227 => Some("CKM_POLY1305_KEY_GEN"),
        0x00001228 => Some("CKM_POLY1305"),
        0x0000140B => Some("CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS"),
        0x00002000 => Some("CKM_DSA_PARAMETER_GEN"),
        0x00002001 => Some("CKM_DH_PKCS_PARAMETER_GEN"),
        0x00002002 => Some("CKM_X9_42_DH_PARAMETER_GEN"),
        0x00002003 => Some("CKM_DSA_PROBABILISTIC_PARAMETER_GEN"),
        0x00002004 => Some("CKM_DSA_SHAWE_TAYLOR_PARAMETER_GEN"),
        0x00002005 => Some("CKM_DSA_FIPS_G_GEN"),
        0x00002104 => Some("CKM_AES_OFB"),
        0x00002105 => Some("CKM_AES_CFB64"),
        0x00002106 => Some("CKM_AES_CFB8"),
        0x00002107 => Some("CKM_AES_CFB128"),
        0x00002108 => Some("CKM_AES_CFB1"),
        0x00002109 => Some("CKM_AES_KEY_WRAP"),
        0x0000210A => Some("CKM_AES_KEY_WRAP_PAD"),
        0x0000210B => Some("CKM_AES_KEY_WRAP_KWP"),
        0x0000210C => Some("CKM_AES_KEY_WRAP_PKCS7"),
        0x00004001 => Some("CKM_RSA_PKCS_TPM_1_1"),
        0x00004002 => Some("CKM_RSA_PKCS_OAEP_TPM_1_1"),
        0x00004003 => Some("CKM_SHA_1_KEY_GEN"),
        0x00004004 => Some("CKM_SHA224_KEY_GEN"),
        0x00004005 => Some("CKM_SHA256_KEY_GEN"),
        0x00004006 => Some("CKM_SHA384_KEY_GEN"),
        0x00004007 => Some("CKM_SHA512_KEY_GEN"),
        0x00004008 => Some("CKM_SHA512_224_KEY_GEN"),
        0x00004009 => Some("CKM_SHA512_256_KEY_GEN"),
        0x0000400A => Some("CKM_SHA512_T_KEY_GEN"),
        0x0000400B => Some("CKM_NULL"),
        0x0000400C => Some("CKM_BLAKE2B_160"),
        0x0000400D => Some("CKM_BLAKE2B_160_HMAC"),
        0x0000400E => Some("CKM_BLAKE2B_160_HMAC_GENERAL"),
        0x0000400F => Some("CKM_BLAKE2B_160_KEY_DERIVE"),
        0x00004010 => Some("CKM_BLAKE2B_160_KEY_GEN"),
        0x00004011 => Some("CKM_BLAKE2B_256"),
        0x00004012 => Some("CKM_BLAKE2B_256_HMAC"),
        0x00004013 => Some("CKM_BLAKE2B_256_HMAC_GENERAL"),
        0x00004014 => Some("CKM_BLAKE2B_256_KEY_DERIVE"),
        0x00004015 => Some("CKM_BLAKE2B_256_KEY_GEN"),
        0x00004016 => Some("CKM_BLAKE2B_384"),
        0x00004017 => Some("CKM_BLAKE2B_384_HMAC"),
        0x00004018 => Some("CKM_BLAKE2B_384_HMAC_GENERAL"),
        0x00004019 => Some("CKM_BLAKE2B_384_KEY_DERIVE"),
        0x0000401A => Some("CKM_BLAKE2B_384_KEY_GEN"),
        0x0000401B => Some("CKM_BLAKE2B_512"),
        0x0000401C => Some("CKM_BLAKE2B_512_HMAC"),
        0x0000401D => Some("CKM_BLAKE2B_512_HMAC_GENERAL"),
        0x0000401E => Some("CKM_BLAKE2B_512_KEY_DERIVE"),
        0x0000401F => Some("CKM_BLAKE2B_512_KEY_GEN"),
        0x00004020 => Some("CKM_SALSA20"),
        0x00004021 => Some("CKM_CHACHA20_POLY1305"),
        0x00004022 => Some("CKM_SALSA20_POLY1305"),
        0x00004023 => Some("CKM_X3DH_INITIALIZE"),
        0x00004024 => Some("CKM_X3DH_RESPOND"),
        0x00004025 => Some("CKM_X2RATCHET_INITIALIZE"),
        0x00004026 => Some("CKM_X2RATCHET_RESPOND"),
        0x00004027 => Some("CKM_X2RATCHET_ENCRYPT"),
        0x00004028 => Some("CKM_X2RATCHET_DECRYPT"),
        0x00004029 => Some("CKM_XEDDSA"),
        0x0000402A => Some("CKM_HKDF_DERIVE"),
        0x0000402B => Some("CKM_HKDF_DATA"),
        0x0000402C => Some("CKM_HKDF_KEY_GEN"),
        0x0000402D => Some("CKM_SALSA20_KEY_GEN"),
        0x0000402E => Some("CKM_IKE2_PRF_PLUS_DERIVE"),
        0x0000402F => Some("CKM_IKE_PRF_DERIVE"),
        0x00004030 => Some("CKM_IKE1_PRF_DERIVE"),
        0x00004031 => Some("CKM_IKE1_EXTENDED_DERIVE"),
        0x00004032 => Some("CKM_HSS_KEY_PAIR_GEN"),
        0x00004033 => Some("CKM_HSS"),
        0x00004034 => Some("CKM_XMSS_KEY_PAIR_GEN"),
        0x00004035 => Some("CKM_XMSSMT_KEY_PAIR_GEN"),
        0x00004036 => Some("CKM_XMSS"),
        0x00004037 => Some("CKM_XMSSMT"),
        0x00004038 => Some("CKM_ECDH_X_AES_KEY_WRAP"),
        0x00004039 => Some("CKM_ECDH_COF_AES_KEY_WRAP"),
        0x0000403A => Some("CKM_PUB_KEY_FROM_PRIV_KEY"),
        _ => None,
    }
}

/// `CKM_*` display name for a mechanism id: the official name for
/// a known standard mechanism, falling back to the display-only
/// vendor table for listed vendor ids, or `None` when the id is
/// otherwise vendor-defined or unknown. The caller renders `None`
/// through [`mechanism_label`], never by guessing a name. Display
/// only: naming never affects counts, publication or row presence.
pub(crate) fn mechanism_name(id: u64) -> Option<&'static str> {
    official_mechanism_name(id).or_else(|| crate::vendor_mechanisms::vendor_mechanism_name(id))
}

/// A number read through a table whose layout only looks standard is
/// shown only when it is in the list (allowlist row for
/// `standard_layout` slots). Otherwise it is hidden, and counted.
pub(crate) fn hidden_by_layout(standard_layout_only: bool, id: u64) -> bool {
    standard_layout_only && mechanism_name(id).is_none()
}

/// The one line every text view prints for the calls of [`hidden_by_layout`].
pub(crate) fn hidden_mechanisms_line(calls: u64) -> String {
    format!("mechanism value not in the registry (names unconfirmed): {calls}")
}

/// Table label for any observed mechanism id: the `CKM_*` name when
/// the id is a known standard or listed vendor mechanism,
/// `vendor-defined 0x…` for other ids at or above
/// `CKM_VENDOR_DEFINED` (`0x8000_0000`), and `unknown 0x…` for any
/// other id. The hex is the exact id (`0x{id:x}`, the same spelling
/// as `mechanism_hex`); a label never guesses a vendor's name for
/// its number.
pub(crate) fn mechanism_label(id: u64) -> String {
    mechanism_label_with(id, mechanism_name)
}

/// [`mechanism_label`] with an injectable name lookup: production
/// passes [`mechanism_name`]; the invariance tests pass
/// [`official_mechanism_name`] to render the same capture as if the
/// display-only vendor table were removed. The generic fallback is
/// identical either way — only the resolved name can differ.
pub(crate) fn mechanism_label_with(id: u64, name_of: fn(u64) -> Option<&'static str>) -> String {
    if let Some(name) = name_of(id) {
        return name.to_string();
    }
    if id >= 0x8000_0000 {
        format!("vendor-defined 0x{id:x}")
    } else {
        format!("unknown 0x{id:x}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brief_pinned_mechanisms_resolve() {
        assert_eq!(
            mechanism_name(pkcs11_types::CkMechanismType::AES_GCM.0),
            Some("CKM_AES_GCM")
        );
        assert_eq!(
            mechanism_name(pkcs11_types::CkMechanismType::RSA_PKCS_PSS.0),
            Some("CKM_RSA_PKCS_PSS")
        );
        assert_eq!(
            mechanism_name(pkcs11_types::CkMechanismType::ECDSA.0),
            Some("CKM_ECDSA")
        );
    }

    #[test]
    fn vendor_and_unregistered_ids_have_no_name() {
        assert_eq!(mechanism_name(0x8000_1042), None);
        assert_eq!(mechanism_name(0xFFFF_FFFF), None);
        assert_eq!(mechanism_name(0x0000_FFFF), None);
    }

    #[test]
    fn labels_name_known_ids_and_number_the_rest() {
        assert_eq!(
            mechanism_label(pkcs11_types::CkMechanismType::AES_GCM.0),
            "CKM_AES_GCM"
        );
        // A listed vendor id carries its display name; unlisted ids
        // keep the generic number.
        assert_eq!(mechanism_label(0xCE53_4351), "CKM_NSS_AES_KEY_WRAP");
        assert_eq!(mechanism_label(0xCE53_43A9), "vendor-defined 0xce5343a9");
        assert_eq!(mechanism_label(0x0000_FFFF), "unknown 0xffff");
    }

    #[test]
    fn label_boundary_is_the_vendor_defined_base() {
        assert_eq!(mechanism_label(0x7FFF_FFFF), "unknown 0x7fffffff");
        assert_eq!(mechanism_label(0x8000_0000), "vendor-defined 0x80000000");
        assert_eq!(mechanism_label(0xFFFF_FFFF), "vendor-defined 0xffffffff");
    }

    #[test]
    fn nss_vendor_keygen_ids_are_named() {
        // NSS `lib/util/pkcs11n.h` (`CKM_NSS` = `0xCE534350`): the TLS
        // ephemeral keygen ids from the display-only vendor table, not
        // guesses.
        assert_eq!(
            mechanism_name(0xCE53_437F),
            Some("CKM_NSS_ECDHE_NO_PAIRWISE_CHECK_KEY_PAIR_GEN")
        );
        assert_eq!(
            mechanism_name(0xCE53_4380),
            Some("CKM_NSS_ML_KEM_KEY_PAIR_GEN")
        );
        assert_eq!(
            mechanism_name(0xCE53_437D),
            Some("CKM_NSS_KYBER_KEY_PAIR_GEN")
        );
    }

    #[test]
    fn cloudhsm_vendor_ids_are_named() {
        // AWS CloudHSM Client SDK 5 `cloudhsm_pkcs11_vendor_defs.h`
        // (`CKM_VENDOR_DEFINED |` the documented offset or id).
        for (id, name) in [
            (0x8000_0001, "CKM_CLOUDHSM_SP800_108_COUNTER_KDF"),
            (0x8000_001C, "CKM_CLOUDHSM_ML_DSA_KEY_PAIR_GEN"),
            (0x8000_1087, "CKM_CLOUDHSM_AES_GCM"),
            (0x8000_2109, "CKM_CLOUDHSM_AES_KEY_WRAP_NO_PAD"),
            (0x8000_210A, "CKM_CLOUDHSM_AES_KEY_WRAP_PKCS5_PAD"),
            (0x8000_216F, "CKM_CLOUDHSM_AES_KEY_WRAP_ZERO_PAD"),
        ] {
            assert_eq!(mechanism_name(id), Some(name), "id 0x{id:x}");
        }
    }

    #[test]
    fn yubico_vendor_ids_are_named() {
        // Yubico YubiHSM 2, yubihsm-shell `pkcs11/pkcs11y.h`
        // (`CKM_VENDOR_DEFINED | 0x59554200 |` the `lib/yubihsm.h`
        // object type).
        assert_eq!(mechanism_name(0xD955_4204), Some("CKM_YUBICO_AES_CCM_WRAP"));
        assert_eq!(mechanism_name(0xD955_4209), Some("CKM_YUBICO_RSA_WRAP"));
    }

    #[test]
    fn luna_vendor_ids_are_named() {
        // Thales Luna, spelled exactly as the vendor spells them (no
        // vendor prefix of their own): the 7.1 counter-mode KDF page
        // and the JSP 7.1.0 `LunaAPI` constant values.
        for (id, name) in [
            (0x8000_0160, "CKM_ECDSA_KEY_PAIR_GEN_W_EXTRA_BITS"),
            (0x8000_0A02, "CKM_NIST_PRF_KDF"),
            (0x8000_0A03, "CKM_PRF_KDF"),
            (0x8000_0B04, "CKM_SM3_KEY_DERIVATION"),
        ] {
            assert_eq!(mechanism_name(id), Some(name), "id 0x{id:x}");
        }
    }

    #[test]
    fn excluded_vendor_ids_still_have_no_name() {
        // Verified vendor ids the display table purpose-filters out stay
        // bare numbers: pure sign/verify (CloudHSM ML-DSA, ext-mu
        // ML-DSA, EdDSA), pure encrypt (Luna ECIES), and two further
        // Luna ids reserved for unobserved vendor cloning functions,
        // left unnamed.
        assert_eq!(mechanism_name(0x8000_001D), None);
        assert_eq!(mechanism_name(0x8000_001E), None);
        assert_eq!(mechanism_name(0x8000_1057), None);
        assert_eq!(mechanism_name(0x8000_0A00), None);
        assert_eq!(mechanism_name(0x8000_0208), None);
        assert_eq!(mechanism_name(0x8000_0209), None);
    }

    #[test]
    fn vendor_labels_differ_from_table_free_labels_only_by_name() {
        // Removing the display-only vendor table must change only the
        // displayed name: the same ids through the table-free lookup
        // keep every generic label and swap each listed vendor name
        // for its exact-number fallback.
        let with_table = mechanism_label;
        let without_table = |id| mechanism_label_with(id, official_mechanism_name);
        // Official, unlisted-vendor and unknown ids are identical
        // either way.
        for id in [
            pkcs11_types::CkMechanismType::AES_GCM.0,
            0xCE53_43A9,
            0x8000_1042,
            0x0000_FFFF,
            0x8000_0000,
        ] {
            assert_eq!(with_table(id), without_table(id), "id 0x{id:x}");
        }
        // Listed vendor ids swap name for number, nothing else.
        for (id, name) in [
            (0xCE53_4351, "CKM_NSS_AES_KEY_WRAP"),
            (0xCE53_437F, "CKM_NSS_ECDHE_NO_PAIRWISE_CHECK_KEY_PAIR_GEN"),
            (0x8000_0001, "CKM_CLOUDHSM_SP800_108_COUNTER_KDF"),
            (0xD955_4204, "CKM_YUBICO_AES_CCM_WRAP"),
            (0x8000_0A02, "CKM_NIST_PRF_KDF"),
        ] {
            assert_eq!(with_table(id), name, "id 0x{id:x}");
            assert_eq!(
                without_table(id),
                format!("vendor-defined 0x{id:x}"),
                "id 0x{id:x}"
            );
        }
    }

    #[test]
    fn unassigned_nss_ids_still_have_no_name() {
        assert_eq!(mechanism_name(0xCE53_43A9), None);
        assert_eq!(mechanism_name(0xCE53_4400), None);
    }

    #[test]
    fn official_consts_agree_with_the_table() {
        // Spot-check the table against the typed consts (not the
        // comment source): the generator and the consts must agree.
        for (id, name) in [
            (
                pkcs11_types::CkMechanismType::SHA256_RSA_PKCS.0,
                "CKM_SHA256_RSA_PKCS",
            ),
            (pkcs11_types::CkMechanismType::SHA256.0, "CKM_SHA256"),
            (pkcs11_types::CkMechanismType::AES_ECB.0, "CKM_AES_ECB"),
            (
                pkcs11_types::CkMechanismType::EC_KEY_PAIR_GEN.0,
                "CKM_EC_KEY_PAIR_GEN",
            ),
            (
                pkcs11_types::CkMechanismType::GENERIC_SECRET_KEY_GEN.0,
                "CKM_GENERIC_SECRET_KEY_GEN",
            ),
        ] {
            assert_eq!(mechanism_name(id), Some(name), "id 0x{id:x}");
        }
    }
}
