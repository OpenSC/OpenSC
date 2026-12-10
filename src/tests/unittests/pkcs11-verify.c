/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * pkcs11-verify.c: Unit tests for sc_pkcs11_verify_data()
 *
 * Tests all software signature verification code paths in src/pkcs11/openssl.c
 * using ephemeral OpenSSL keys without requiring a card or PKCS#11 session.
 */
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <openssl/err.h>

#include "pkcs11/mechanism.c"
#include "pkcs11/openssl.c"
#include "torture.h"

struct sc_context *context = NULL;

#define assert_ossl_ok(r) \
	do { \
		if ((r) != 1) \
			ERR_print_errors_fp(stderr); \
		assert_int_equal((r), 1); \
	} while (0)

CK_RV
session_start_operation(struct sc_pkcs11_session *session, int operation_type,
		sc_pkcs11_mechanism_type_t *type, struct sc_pkcs11_operation **operation)
{
	(void)session;
	(void)operation_type;
	(void)type;
	(void)operation;
	fail_msg("Verify unit tests must not start session operations");
	return CKR_GENERAL_ERROR;
}

CK_RV
session_get_operation(struct sc_pkcs11_session *session, int operation_type,
		struct sc_pkcs11_operation **operation)
{
	(void)session;
	(void)operation_type;
	(void)operation;
	fail_msg("Verify unit tests must not get session operations");
	return CKR_GENERAL_ERROR;
}

CK_RV
session_stop_operation(struct sc_pkcs11_session *session, int operation_type)
{
	(void)session;
	(void)operation_type;
	fail_msg("Verify unit tests must not stop session operations");
	return CKR_GENERAL_ERROR;
}

struct test_keys {
	EVP_PKEY *rsa_pkey;
	unsigned char *rsa_spki;
	CK_ULONG rsa_spki_len;
#if !defined(OPENSSL_NO_EC)
	EVP_PKEY *ec_pkey;
	unsigned char *ec_spki;
	CK_ULONG ec_spki_len;
#endif
#ifdef EVP_PKEY_ED25519
	EVP_PKEY *ed25519_pkey;
	unsigned char *ed25519_spki;
	CK_ULONG ed25519_spki_len;
#endif
#ifdef EVP_PKEY_ED448
	EVP_PKEY *ed448_pkey;
	unsigned char *ed448_spki;
	CK_ULONG ed448_spki_len;
#endif
};

static void
encode_spki(EVP_PKEY *pkey, unsigned char **out, CK_ULONG *out_len)
{
	unsigned char *p;
	int len, r;

	len = i2d_PUBKEY(pkey, NULL);
	if (len <= 0)
		ERR_print_errors_fp(stderr);
	assert_true(len > 0);
	*out = malloc((size_t)len);
	assert_non_null(*out);
	p = *out;
	r = i2d_PUBKEY(pkey, &p);
	if (r != len)
		ERR_print_errors_fp(stderr);
	assert_int_equal(r, len);
	*out_len = (CK_ULONG)len;
}

static EVP_PKEY *
generate_rsa_key(void)
{
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey = NULL;
	int r;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	ctx = EVP_PKEY_CTX_new_from_name(context->ossl3ctx->libctx, "RSA", NULL);
#else
	ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
#endif
	assert_non_null(ctx);
	r = EVP_PKEY_keygen_init(ctx);
	assert_ossl_ok(r);
	r = EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
	assert_ossl_ok(r);
	r = EVP_PKEY_keygen(ctx, &pkey);
	assert_ossl_ok(r);
	EVP_PKEY_CTX_free(ctx);
	assert_non_null(pkey);
	return pkey;
}

#if !defined(OPENSSL_NO_EC)
static EVP_PKEY *
generate_ec_key(void)
{
	EVP_PKEY *pkey = NULL;
	int r;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(context->ossl3ctx->libctx, "EC", NULL);
	char group[] = "P-256";
	OSSL_PARAM params[2];

	assert_non_null(ctx);
	r = EVP_PKEY_keygen_init(ctx);
	assert_ossl_ok(r);
	params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0);
	params[1] = OSSL_PARAM_construct_end();
	r = EVP_PKEY_CTX_set_params(ctx, params);
	assert_ossl_ok(r);
	r = EVP_PKEY_generate(ctx, &pkey);
	assert_ossl_ok(r);
	EVP_PKEY_CTX_free(ctx);
#else
	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
	EVP_PKEY_CTX *kctx = NULL;
	EVP_PKEY *params = NULL;

	assert_non_null(pctx);
	r = EVP_PKEY_paramgen_init(pctx);
	assert_ossl_ok(r);
	r = EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1);
	assert_ossl_ok(r);
	r = EVP_PKEY_paramgen(pctx, &params);
	assert_ossl_ok(r);
	EVP_PKEY_CTX_free(pctx);
	assert_non_null(params);

	kctx = EVP_PKEY_CTX_new(params, NULL);
	assert_non_null(kctx);
	r = EVP_PKEY_keygen_init(kctx);
	assert_ossl_ok(r);
	r = EVP_PKEY_keygen(kctx, &pkey);
	assert_ossl_ok(r);
	EVP_PKEY_CTX_free(kctx);
	EVP_PKEY_free(params);
#endif
	assert_non_null(pkey);
	return pkey;
}
#endif

#if defined(EVP_PKEY_ED25519) || defined(EVP_PKEY_ED448)
static EVP_PKEY *
generate_ed_key(int type, const char *name)
{
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey = NULL;
	int r;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	(void)type;
	ctx = EVP_PKEY_CTX_new_from_name(context->ossl3ctx->libctx, name, NULL);
#else
	(void)name;
	ctx = EVP_PKEY_CTX_new_id(type, NULL);
#endif
	if (ctx == NULL && FIPS_mode()) {
		ERR_clear_error();
		return NULL;
	}
	assert_non_null(ctx);
	r = EVP_PKEY_keygen_init(ctx);
	if (r != 1 && FIPS_mode()) {
		ERR_clear_error();
		EVP_PKEY_CTX_free(ctx);
		return NULL;
	}
	assert_ossl_ok(r);
	r = EVP_PKEY_keygen(ctx, &pkey);
	if (r != 1 && FIPS_mode()) {
		ERR_clear_error();
		EVP_PKEY_CTX_free(ctx);
		EVP_PKEY_free(pkey);
		return NULL;
	}
	assert_ossl_ok(r);
	EVP_PKEY_CTX_free(ctx);
	assert_non_null(pkey);
	return pkey;
}
#endif

static int
setup_group(void **state)
{
	struct test_keys *keys;
	int r;

	r = sc_establish_context(&context, "pkcs11-verify");
	assert_int_equal(r, SC_SUCCESS);
	assert_non_null(context);

	keys = calloc(1, sizeof(*keys));
	assert_non_null(keys);

	keys->rsa_pkey = generate_rsa_key();
	encode_spki(keys->rsa_pkey, &keys->rsa_spki, &keys->rsa_spki_len);

#if !defined(OPENSSL_NO_EC)
	keys->ec_pkey = generate_ec_key();
	encode_spki(keys->ec_pkey, &keys->ec_spki, &keys->ec_spki_len);
#endif
#ifdef EVP_PKEY_ED25519
	keys->ed25519_pkey = generate_ed_key(EVP_PKEY_ED25519, "ED25519");
	if (keys->ed25519_pkey != NULL)
		encode_spki(keys->ed25519_pkey, &keys->ed25519_spki, &keys->ed25519_spki_len);
#endif
#ifdef EVP_PKEY_ED448
	keys->ed448_pkey = generate_ed_key(EVP_PKEY_ED448, "ED448");
	if (keys->ed448_pkey != NULL)
		encode_spki(keys->ed448_pkey, &keys->ed448_spki, &keys->ed448_spki_len);
#endif

	*state = keys;
	return 0;
}

static int
teardown_group(void **state)
{
	struct test_keys *keys = *state;

	if (keys != NULL) {
		EVP_PKEY_free(keys->rsa_pkey);
		free(keys->rsa_spki);
#if !defined(OPENSSL_NO_EC)
		EVP_PKEY_free(keys->ec_pkey);
		free(keys->ec_spki);
#endif
#ifdef EVP_PKEY_ED25519
		EVP_PKEY_free(keys->ed25519_pkey);
		free(keys->ed25519_spki);
#endif
#ifdef EVP_PKEY_ED448
		EVP_PKEY_free(keys->ed448_pkey);
		free(keys->ed448_spki);
#endif
		free(keys);
	}
	if (context != NULL) {
		assert_int_equal(sc_release_context(context), SC_SUCCESS);
		context = NULL;
	}
	return 0;
}

static void
init_md_op(sc_pkcs11_operation_t *op, const char *alg,
		const unsigned char *data, size_t data_len)
{
	EVP_MD *md = sc_evp_md(context, alg);
	EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
	int r;

	memset(op, 0, sizeof(*op));
	assert_non_null(md);
	assert_non_null(md_ctx);
	r = EVP_DigestInit(md_ctx, md);
	assert_ossl_ok(r);
	r = EVP_DigestUpdate(md_ctx, data, data_len);
	assert_ossl_ok(r);
	sc_evp_md_free(md);
	op->priv_data = md_ctx;
}

static void
clear_md_op(sc_pkcs11_operation_t *op)
{
	EVP_MD_CTX_free((EVP_MD_CTX *)op->priv_data);
	op->priv_data = NULL;
}

static void
compute_digest(const char *alg, const unsigned char *data, size_t data_len,
		unsigned char *out, unsigned int *out_len)
{
	EVP_MD *md = sc_evp_md(context, alg);
	EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
	int r;

	assert_non_null(md);
	assert_non_null(md_ctx);
	r = EVP_DigestInit(md_ctx, md);
	assert_ossl_ok(r);
	r = EVP_DigestUpdate(md_ctx, data, data_len);
	assert_ossl_ok(r);
	r = EVP_DigestFinal(md_ctx, out, out_len);
	assert_ossl_ok(r);
	EVP_MD_CTX_free(md_ctx);
	sc_evp_md_free(md);
}

static int
sign_digest_evp(EVP_PKEY *pkey, const char *alg,
		const unsigned char *data, size_t data_len,
		unsigned char **sig, size_t *sig_len)
{
	EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
	int r, ok = 0;

	assert_non_null(md_ctx);
	r = sc_evp_digest_sign_init(context, md_ctx, NULL, alg, pkey);
	if (r == 1 &&
			EVP_DigestSignUpdate(md_ctx, data, data_len) == 1 &&
			EVP_DigestSignFinal(md_ctx, NULL, sig_len) == 1) {
		*sig = malloc(*sig_len);
		assert_non_null(*sig);
		if (EVP_DigestSignFinal(md_ctx, *sig, sig_len) == 1) {
			ok = 1;
		} else {
			free(*sig);
			*sig = NULL;
		}
	}
	EVP_MD_CTX_free(md_ctx);
	return ok;
}

static void
sign_rsa_pss(EVP_PKEY *pkey, const char *hash_alg, const char *mgf_alg, int sLen,
		const unsigned char *digest, size_t digest_len,
		unsigned char **sig, size_t *sig_len)
{
	EVP_MD *hash_md = sc_evp_md(context, hash_alg);
	EVP_MD *mgf_md = sc_evp_md(context, mgf_alg);
	EVP_PKEY_CTX *ctx = sc_evp_pkey_ctx_new(context, pkey);
	int r;

	assert_non_null(hash_md);
	assert_non_null(mgf_md);
	assert_non_null(ctx);
	r = EVP_PKEY_sign_init(ctx);
	assert_ossl_ok(r);
	r = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING);
	assert_ossl_ok(r);
	r = EVP_PKEY_CTX_set_signature_md(ctx, hash_md);
	assert_ossl_ok(r);
	r = EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, mgf_md);
	assert_ossl_ok(r);
	r = EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, sLen);
	assert_ossl_ok(r);
	r = EVP_PKEY_sign(ctx, NULL, sig_len, digest, digest_len);
	assert_ossl_ok(r);
	*sig = malloc(*sig_len);
	assert_non_null(*sig);
	r = EVP_PKEY_sign(ctx, *sig, sig_len, digest, digest_len);
	assert_ossl_ok(r);
	EVP_PKEY_CTX_free(ctx);
	sc_evp_md_free(mgf_md);
	sc_evp_md_free(hash_md);
}

static void
test_verify_invalid_inputs(void **state)
{
	struct test_keys *keys = *state;
	unsigned char data[] = "hello opensc";
	unsigned char sig[64] = {0};
	unsigned char bad_spki[] = {0x30, 0x01, 0xff};
	CK_MECHANISM mech = {CKM_SHA256_RSA_PKCS, NULL, 0};
	sc_pkcs11_operation_t md_op;
	CK_RV rv;

	/* NULL mechanism */
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, NULL, NULL, data, sizeof(data), sig, sizeof(sig));
	assert_int_equal(rv, CKR_ARGUMENTS_BAD);

	/* NULL pubkey and pubkey_len > LONG_MAX */
	rv = sc_pkcs11_verify_data(NULL, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, data, sizeof(data), sig, sizeof(sig));
	assert_int_equal(rv, CKR_ARGUMENTS_BAD);

	rv = sc_pkcs11_verify_data(keys->rsa_spki, (CK_ULONG)LONG_MAX + 1UL,
			NULL, 0, &mech, NULL, data, sizeof(data), sig, sizeof(sig));
	assert_int_equal(rv, CKR_ARGUMENTS_BAD);

	/* Malformed SPKI */
	rv = sc_pkcs11_verify_data(bad_spki, sizeof(bad_spki),
			NULL, 0, &mech, NULL, data, sizeof(data), sig, sizeof(sig));
	assert_int_equal(rv, CKR_GENERAL_ERROR);

	/* Unsupported mechanism */
	mech.mechanism = CKM_VENDOR_DEFINED;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, data, sizeof(data), sig, sizeof(sig));
	assert_int_equal(rv, CKR_ARGUMENTS_BAD);

	/* CKM_ECDSA with unexpected md != NULL */
	init_md_op(&md_op, "sha256", data, sizeof(data));
	mech.mechanism = CKM_ECDSA;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, &md_op, data, sizeof(data), sig, sizeof(sig));
	assert_int_equal(rv, CKR_ARGUMENTS_BAD);
	clear_md_op(&md_op);
}

static void
test_verify_rsa_pkcs_evp(void **state)
{
	struct test_keys *keys = *state;
	const struct {
		CK_MECHANISM_TYPE mech;
		const char *alg;
		int required;
	} cases[] = {
			{CKM_SHA224_RSA_PKCS,    "sha224",	1},
			{CKM_SHA256_RSA_PKCS,    "sha256",	1},
			{CKM_SHA384_RSA_PKCS,    "sha384",	1},
			{CKM_SHA512_RSA_PKCS,    "sha512",	1},
			{CKM_SHA1_RSA_PKCS,	    "sha1",	    0},
			{CKM_MD5_RSA_PKCS,	   "md5",	  0},
			{CKM_RIPEMD160_RSA_PKCS, "ripemd160", 0},
	};
	unsigned char msg[] = "RSA PKCS#1 v1.5 verification test message";
	unsigned char bad_msg[] = "RSA PKCS#1 v1.5 tampered message";
	size_t i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		unsigned char *sig = NULL;
		size_t sig_len = 0;
		CK_MECHANISM mech = {cases[i].mech, NULL, 0};
		sc_pkcs11_operation_t md_op;
		CK_RV rv;

		if (!cases[i].required && FIPS_mode())
			continue;

		if (!sign_digest_evp(keys->rsa_pkey, cases[i].alg, msg, sizeof(msg), &sig, &sig_len)) {
			assert_false(cases[i].required);
			continue;
		}

		/* Valid signature */
		init_md_op(&md_op, cases[i].alg, msg, sizeof(msg));
		rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
				NULL, 0, &mech, &md_op, NULL, 0, sig, (CK_ULONG)sig_len);
		clear_md_op(&md_op);
		assert_int_equal(rv, CKR_OK);

		/* Tampered message */
		init_md_op(&md_op, cases[i].alg, bad_msg, sizeof(bad_msg));
		rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
				NULL, 0, &mech, &md_op, NULL, 0, sig, (CK_ULONG)sig_len);
		clear_md_op(&md_op);
		assert_int_equal(rv, CKR_SIGNATURE_INVALID);

		/* Corrupted signature */
		sig[0] ^= 0x01;
		init_md_op(&md_op, cases[i].alg, msg, sizeof(msg));
		rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
				NULL, 0, &mech, &md_op, NULL, 0, sig, (CK_ULONG)sig_len);
		clear_md_op(&md_op);
		assert_int_equal(rv, CKR_SIGNATURE_INVALID);
		sig[0] ^= 0x01;

		/* Missing md / missing digest context */
		rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
				NULL, 0, &mech, NULL, msg, sizeof(msg), sig, (CK_ULONG)sig_len);
		assert_int_equal(rv, CKR_GENERAL_ERROR);

		memset(&md_op, 0, sizeof(md_op));
		rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
				NULL, 0, &mech, &md_op, msg, sizeof(msg), sig, (CK_ULONG)sig_len);
		assert_int_equal(rv, CKR_GENERAL_ERROR);

#if !defined(OPENSSL_NO_EC)
		/* Wrong key type */
		init_md_op(&md_op, cases[i].alg, msg, sizeof(msg));
		rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
				NULL, 0, &mech, &md_op, NULL, 0, sig, (CK_ULONG)sig_len);
		clear_md_op(&md_op);
		assert_int_equal(rv, CKR_KEY_TYPE_INCONSISTENT);
#endif

		free(sig);
	}
}

static void
test_verify_rsa_raw(void **state)
{
	struct test_keys *keys = *state;
	unsigned char payload[] = "raw pkcs1 v1.5 payload";
	unsigned char wrong_payload[] = "raw pkcs1 v1.5 WRONG!!";
	unsigned char *raw_block = NULL;
	unsigned char *sig = NULL;
	size_t sig_len = 0;
	int key_size, r;
	EVP_PKEY_CTX *ctx;
	CK_MECHANISM mech = {CKM_RSA_PKCS, NULL, 0};
	CK_RV rv;

	if (FIPS_mode())
		skip();

	/* CKM_RSA_PKCS */
	ctx = sc_evp_pkey_ctx_new(context, keys->rsa_pkey);
	assert_non_null(ctx);
	r = EVP_PKEY_sign_init(ctx);
	assert_ossl_ok(r);
	r = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING);
	assert_ossl_ok(r);
	r = EVP_PKEY_sign(ctx, NULL, &sig_len, payload, sizeof(payload));
	assert_ossl_ok(r);
	sig = malloc(sig_len);
	assert_non_null(sig);
	r = EVP_PKEY_sign(ctx, sig, &sig_len, payload, sizeof(payload));
	assert_ossl_ok(r);
	EVP_PKEY_CTX_free(ctx);

	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, payload, sizeof(payload), sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_OK);

	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, wrong_payload, sizeof(wrong_payload), sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);

	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, NULL, 0, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);

	sig[0] ^= 0x01;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, payload, sizeof(payload), sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);
	sig[0] ^= 0x01;

#if !defined(OPENSSL_NO_EC)
	rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
			NULL, 0, &mech, NULL, payload, sizeof(payload), sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_KEY_TYPE_INCONSISTENT);
#endif
	free(sig);
	sig = NULL;

	/* CKM_RSA_X_509 */
	key_size = EVP_PKEY_size(keys->rsa_pkey);
	assert_true(key_size > 0);
	raw_block = calloc(1, (size_t)key_size);
	assert_non_null(raw_block);
	/* Keep leading byte 0x00 so raw_block < RSA modulus */
	memset(raw_block + 1, 0x42, (size_t)key_size - 1);

	ctx = sc_evp_pkey_ctx_new(context, keys->rsa_pkey);
	assert_non_null(ctx);
	r = EVP_PKEY_sign_init(ctx);
	assert_ossl_ok(r);
	r = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING);
	assert_ossl_ok(r);
	r = EVP_PKEY_sign(ctx, NULL, &sig_len, raw_block, (size_t)key_size);
	assert_ossl_ok(r);
	sig = malloc(sig_len);
	assert_non_null(sig);
	r = EVP_PKEY_sign(ctx, sig, &sig_len, raw_block, (size_t)key_size);
	assert_ossl_ok(r);
	EVP_PKEY_CTX_free(ctx);

	mech.mechanism = CKM_RSA_X_509;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, raw_block, (CK_ULONG)key_size, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_OK);

	sig[0] ^= 0x01;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, raw_block, (CK_ULONG)key_size, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);
	sig[0] ^= 0x01;

	raw_block[1] ^= 0x01;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, raw_block, (CK_ULONG)key_size, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);

	free(sig);
	free(raw_block);
}

static void
test_verify_rsa_pss(void **state)
{
	struct test_keys *keys = *state;
	unsigned char msg[] = "RSA-PSS verification test message";
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digest_len = 0;
	unsigned char *sig = NULL;
	size_t sig_len = 0;
	CK_RSA_PKCS_PSS_PARAMS params;
	CK_MECHANISM mech = {CKM_RSA_PKCS_PSS, &params, sizeof(params)};
	sc_pkcs11_operation_t md_op;
	CK_RV rv;

	/* Pre-hashed CKM_RSA_PKCS_PSS with SHA-256 / MGF1-SHA-256 / sLen=32 */
	compute_digest("sha256", msg, sizeof(msg), digest, &digest_len);
	sign_rsa_pss(keys->rsa_pkey, "sha256", "sha256", 32, digest, digest_len, &sig, &sig_len);

	params.hashAlg = CKM_SHA256;
	params.mgf = CKG_MGF1_SHA256;
	params.sLen = 32;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_OK);

	/* pkcs11-tool auto-detect salt length MSB sentinel */
	params.sLen = ((CK_ULONG)1) << (sizeof(CK_ULONG) * CHAR_BIT - 1);
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_OK);

	/* Salt length exceeding maximum permissible for the key (k - 2 - hLen) must be rejected */
	params.sLen = (CK_ULONG)EVP_PKEY_size(keys->rsa_pkey);
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_MECHANISM_PARAM_INVALID);
	params.sLen = 32;

	/* Corrupted signature */
	sig[0] ^= 0x80;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);
	sig[0] ^= 0x80;

	/* Wrong digest length */
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len - 1, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);

	/* Wrong salt length */
	params.sLen = 0;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);
	params.sLen = 32;

	/* Invalid parameter storage */
	mech.pParameter = NULL;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_MECHANISM_PARAM_INVALID);
	mech.pParameter = &params;

#if !defined(OPENSSL_NO_EC)
	/* Wrong key type */
	rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_KEY_TYPE_INCONSISTENT);
#endif
	free(sig);
	sig = NULL;

	/* Mixed hash/MGF (SHA-256 + MGF1-SHA-384) and sLen = 0 */
	sign_rsa_pss(keys->rsa_pkey, "sha256", "sha384", 0, digest, digest_len, &sig, &sig_len);
	params.hashAlg = CKM_SHA256;
	params.mgf = CKG_MGF1_SHA384;
	params.sLen = 0;
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_OK);
	free(sig);
	sig = NULL;

	/* Combined CKM_SHA256_RSA_PKCS_PSS with md != NULL */
	sign_rsa_pss(keys->rsa_pkey, "sha256", "sha256", 32, digest, digest_len, &sig, &sig_len);
	mech.mechanism = CKM_SHA256_RSA_PKCS_PSS;
	params.hashAlg = CKM_SHA256;
	params.mgf = CKG_MGF1_SHA256;
	params.sLen = 32;

	init_md_op(&md_op, "sha256", msg, sizeof(msg));
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, &md_op, NULL, 0, sig, (CK_ULONG)sig_len);
	clear_md_op(&md_op);
	assert_int_equal(rv, CKR_OK);

	/* Combined PSS with missing md */
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, msg, sizeof(msg), sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_GENERAL_ERROR);

	/* Combined PSS with hashAlg mismatch */
	params.hashAlg = CKM_SHA384;
	init_md_op(&md_op, "sha256", msg, sizeof(msg));
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, &md_op, NULL, 0, sig, (CK_ULONG)sig_len);
	clear_md_op(&md_op);
	assert_int_equal(rv, CKR_MECHANISM_PARAM_INVALID);

	free(sig);
}

#if !defined(OPENSSL_NO_EC)
static void
test_verify_ecdsa(void **state)
{
	struct test_keys *keys = *state;
	const struct {
		CK_MECHANISM_TYPE mech;
		const char *alg;
	} cases[] = {
			{CKM_ECDSA_SHA224, "sha224"},
			{CKM_ECDSA_SHA256, "sha256"},
			{CKM_ECDSA_SHA384, "sha384"},
			{CKM_ECDSA_SHA512, "sha512"},
	};
	unsigned char msg[] = "ECDSA verification test message";
	unsigned char bad_msg[] = "ECDSA tampered message";
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digest_len = 0;
	unsigned char rs_sig[64];
	unsigned char *der_sig = NULL;
	size_t der_sig_len = 0;
	EVP_PKEY_CTX *ctx;
	CK_MECHANISM mech;
	CK_RV rv;
	int r;
	size_t i;

	/* Combined CKM_ECDSA_SHA* with both md != NULL (EVP) and md == NULL (on-card hash) */
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		sc_pkcs11_operation_t md_op;

		r = sign_digest_evp(keys->ec_pkey, cases[i].alg,
				msg, sizeof(msg), &der_sig, &der_sig_len);
		assert_int_equal(r, 1);
		r = sc_asn1_sig_value_sequence_to_rs(context, der_sig, der_sig_len,
				rs_sig, sizeof(rs_sig));
		free(der_sig);
		der_sig = NULL;
		assert_int_equal(r, (int)sizeof(rs_sig));

		mech.mechanism = cases[i].mech;
		mech.pParameter = NULL;
		mech.ulParameterLen = 0;

		/* Path 1: md != NULL */
		init_md_op(&md_op, cases[i].alg, msg, sizeof(msg));
		rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
				NULL, 0, &mech, &md_op, NULL, 0, rs_sig, sizeof(rs_sig));
		clear_md_op(&md_op);
		assert_int_equal(rv, CKR_OK);

		rs_sig[0] ^= 0x01;
		init_md_op(&md_op, cases[i].alg, msg, sizeof(msg));
		rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
				NULL, 0, &mech, &md_op, NULL, 0, rs_sig, sizeof(rs_sig));
		clear_md_op(&md_op);
		assert_int_equal(rv, CKR_SIGNATURE_INVALID);
		rs_sig[0] ^= 0x01;

		/* Path 1 wrong key type (RSA SPKI) */
		init_md_op(&md_op, cases[i].alg, msg, sizeof(msg));
		rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
				NULL, 0, &mech, &md_op, NULL, 0, rs_sig, sizeof(rs_sig));
		clear_md_op(&md_op);
		assert_int_equal(rv, CKR_KEY_TYPE_INCONSISTENT);

		/* Path 2: md == NULL (hash computed inside verify_ecdsa) */
		rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
				NULL, 0, &mech, NULL, msg, sizeof(msg), rs_sig, sizeof(rs_sig));
		assert_int_equal(rv, CKR_OK);

		rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
				NULL, 0, &mech, NULL, bad_msg, sizeof(bad_msg), rs_sig, sizeof(rs_sig));
		assert_int_equal(rv, CKR_SIGNATURE_INVALID);

		rs_sig[sizeof(rs_sig) - 1] ^= 0x01;
		rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
				NULL, 0, &mech, NULL, msg, sizeof(msg), rs_sig, sizeof(rs_sig));
		assert_int_equal(rv, CKR_SIGNATURE_INVALID);
		rs_sig[sizeof(rs_sig) - 1] ^= 0x01;

		/* Wrong key type (RSA SPKI) */
		rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
				NULL, 0, &mech, NULL, msg, sizeof(msg), rs_sig, sizeof(rs_sig));
		assert_int_equal(rv, CKR_KEY_TYPE_INCONSISTENT);
	}

	/* Raw CKM_ECDSA over pre-hashed digest */
	compute_digest("sha256", msg, sizeof(msg), digest, &digest_len);
	ctx = sc_evp_pkey_ctx_new(context, keys->ec_pkey);
	assert_non_null(ctx);
	r = EVP_PKEY_sign_init(ctx);
	assert_ossl_ok(r);
	r = EVP_PKEY_sign(ctx, NULL, &der_sig_len, digest, digest_len);
	assert_ossl_ok(r);
	der_sig = malloc(der_sig_len);
	assert_non_null(der_sig);
	r = EVP_PKEY_sign(ctx, der_sig, &der_sig_len, digest, digest_len);
	assert_ossl_ok(r);
	EVP_PKEY_CTX_free(ctx);

	r = sc_asn1_sig_value_sequence_to_rs(context, der_sig, der_sig_len,
			rs_sig, sizeof(rs_sig));
	free(der_sig);
	assert_int_equal(r, (int)sizeof(rs_sig));

	mech.mechanism = CKM_ECDSA;
	mech.pParameter = NULL;
	mech.ulParameterLen = 0;

	rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, rs_sig, sizeof(rs_sig));
	assert_int_equal(rv, CKR_OK);

	digest[0] ^= 0x01;
	rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, rs_sig, sizeof(rs_sig));
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);
	digest[0] ^= 0x01;

	/* Wrong key type */
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, digest, digest_len, rs_sig, sizeof(rs_sig));
	assert_int_equal(rv, CKR_KEY_TYPE_INCONSISTENT);
}
#endif /* !defined(OPENSSL_NO_EC) */

#if defined(EVP_PKEY_ED25519) || defined(EVP_PKEY_ED448)
static void
verify_eddsa_key(EVP_PKEY *pkey, unsigned char *spki, CK_ULONG spki_len)
{
	unsigned char msg[] = "EdDSA verification test message";
	unsigned char bad_msg[] = "EdDSA tampered message";
	unsigned char *sig = NULL;
	size_t sig_len = 0;
	EVP_MD_CTX *md_ctx;
	CK_MECHANISM mech = {CKM_EDDSA, NULL, 0};
	CK_RV rv;
	int r;

	md_ctx = EVP_MD_CTX_new();
	assert_non_null(md_ctx);
	r = sc_evp_digest_sign_init(context, md_ctx, NULL, NULL, pkey);
	assert_ossl_ok(r);
	r = EVP_DigestSign(md_ctx, NULL, &sig_len, msg, sizeof(msg));
	assert_ossl_ok(r);
	sig = malloc(sig_len);
	assert_non_null(sig);
	r = EVP_DigestSign(md_ctx, sig, &sig_len, msg, sizeof(msg));
	assert_ossl_ok(r);
	EVP_MD_CTX_free(md_ctx);

	/* Valid signature */
	rv = sc_pkcs11_verify_data(spki, spki_len,
			NULL, 0, &mech, NULL, msg, sizeof(msg), sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_OK);

	/* Tampered message */
	rv = sc_pkcs11_verify_data(spki, spki_len,
			NULL, 0, &mech, NULL, bad_msg, sizeof(bad_msg), sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);

	/* Corrupted signature */
	sig[0] ^= 0x01;
	rv = sc_pkcs11_verify_data(spki, spki_len,
			NULL, 0, &mech, NULL, msg, sizeof(msg), sig, (CK_ULONG)sig_len);
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);
	sig[0] ^= 0x01;

	/* Truncated signature */
	rv = sc_pkcs11_verify_data(spki, spki_len,
			NULL, 0, &mech, NULL, msg, sizeof(msg), sig, (CK_ULONG)(sig_len - 1));
	assert_int_equal(rv, CKR_SIGNATURE_INVALID);

	free(sig);
}

static void
test_verify_eddsa(void **state)
{
	struct test_keys *keys = *state;
	unsigned char msg[] = "EdDSA wrong key type test";
	unsigned char sig[64] = {0};
	CK_MECHANISM mech = {CKM_EDDSA, NULL, 0};
	CK_RV rv;
	int tested = 0;

#ifdef EVP_PKEY_ED25519
	if (keys->ed25519_pkey != NULL) {
		verify_eddsa_key(keys->ed25519_pkey, keys->ed25519_spki, keys->ed25519_spki_len);
		tested = 1;
	}
#endif
#ifdef EVP_PKEY_ED448
	if (keys->ed448_pkey != NULL) {
		verify_eddsa_key(keys->ed448_pkey, keys->ed448_spki, keys->ed448_spki_len);
		tested = 1;
	}
#endif

	/* Wrong key types */
	rv = sc_pkcs11_verify_data(keys->rsa_spki, keys->rsa_spki_len,
			NULL, 0, &mech, NULL, msg, sizeof(msg), sig, sizeof(sig));
	assert_int_equal(rv, CKR_GENERAL_ERROR);

#if !defined(OPENSSL_NO_EC)
	rv = sc_pkcs11_verify_data(keys->ec_spki, keys->ec_spki_len,
			NULL, 0, &mech, NULL, msg, sizeof(msg), sig, sizeof(sig));
	assert_int_equal(rv, CKR_GENERAL_ERROR);
#endif

	if (!tested)
		skip();
}
#endif /* defined(EVP_PKEY_ED25519) || defined(EVP_PKEY_ED448) */

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(test_verify_invalid_inputs),
			cmocka_unit_test(test_verify_rsa_pkcs_evp),
			cmocka_unit_test(test_verify_rsa_raw),
			cmocka_unit_test(test_verify_rsa_pss),
#if !defined(OPENSSL_NO_EC)
			cmocka_unit_test(test_verify_ecdsa),
#endif
#if defined(EVP_PKEY_ED25519) || defined(EVP_PKEY_ED448)
			cmocka_unit_test(test_verify_eddsa),
#endif
	};

	return cmocka_run_group_tests(tests, setup_group, teardown_group);
}
