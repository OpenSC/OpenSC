/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Host-side tests for the ePass2003 FIPS modern RSA sign path selection and
 * SM APDU construction.  The driver is compiled into the test so its static
 * helpers can be exercised directly; all card I/O is simulated.
 */
#include "libopensc/card-epass2003.c"
#include "torture.h"

static const u8 sha256_digestinfo_prefix[] = {
		0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
		0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};

struct captured_apdu {
	unsigned int cla;
	unsigned int ins;
	unsigned int p1;
	unsigned int p2;
	size_t lc;
	u8 data[512];
};

static struct {
	unsigned int count;
	struct captured_apdu apdus[8];
} sim;

static int
sim_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	struct captured_apdu *cap;

	(void)reader;
	assert_true(sim.count < sizeof(sim.apdus) / sizeof(sim.apdus[0]));
	cap = &sim.apdus[sim.count++];
	memset(cap, 0, sizeof(*cap));
	cap->cla = apdu->cla;
	cap->ins = apdu->ins;
	cap->p1 = apdu->p1;
	cap->p2 = apdu->p2;
	cap->lc = apdu->lc;
	assert_true(apdu->lc <= sizeof(cap->data));
	if (apdu->lc != 0)
		memcpy(cap->data, apdu->data, apdu->lc);

	apdu->sw1 = 0x90;
	apdu->sw2 = 0x00;

	/* Return a deterministic 256-byte response for PSO commands. */
	if (apdu->ins == 0x2A && apdu->resp != NULL && apdu->resplen >= 256) {
		size_t i;

		for (i = 0; i < 256; i++)
			apdu->resp[i] = (u8)(0xA0 + i);
		apdu->resplen = 256;
	}
	return SC_SUCCESS;
}

static struct sc_reader_operations sim_reader_ops;

struct fixture {
	sc_context_t ctx;
	sc_reader_t reader;
	sc_card_t card;
	struct sc_card_operations ops;
	epass2003_exdata exdata;
};

static int
setup(void **state)
{
	struct fixture *f = calloc(1, sizeof(*f));

	assert_non_null(f);
	memset(&sim, 0, sizeof(sim));
	sim_reader_ops.transmit = sim_transmit;

	f->ctx.debug = 0;
	f->reader.ctx = &f->ctx;
	f->reader.name = "Simulated reader";
	f->reader.ops = &sim_reader_ops;
	f->card.ctx = &f->ctx;
	f->card.reader = &f->reader;
	f->card.ops = &f->ops;
	f->card.caps = SC_CARD_CAP_APDU_EXT;
	f->ops.check_sw = epass2003_check_sw;
	f->card.drv_data = &f->exdata;
	f->exdata.bFipsCertification = 1;

	*state = f;
	return 0;
}

static int
teardown(void **state)
{
	free(*state);
	return 0;
}

static void
make_pkcs1_sha256_block(u8 *block, size_t blocklen, const u8 digest[32])
{
	size_t sep;

	assert_true(blocklen >= 1 + 1 + 8 + 1 + sizeof(sha256_digestinfo_prefix) + 32);
	memset(block, 0xFF, blocklen);
	block[0] = 0x00;
	block[1] = 0x01;
	sep = blocklen - 32 - sizeof(sha256_digestinfo_prefix) - 1;
	block[sep] = 0x00;
	memcpy(block + sep + 1, sha256_digestinfo_prefix, sizeof(sha256_digestinfo_prefix));
	memcpy(block + blocklen - 32, digest, 32);
}

static void
check_mse(struct captured_apdu *cap, unsigned int p2, u8 alg_ref, unsigned short fid)
{
	const u8 expected[7] = {
			0x80, 0x01, alg_ref, 0x81, 0x02,
			(u8)(fid >> 8), (u8)(fid & 0xff)};

	assert_int_equal(cap->ins, 0x22);
	assert_int_equal(cap->p1, 0x41);
	assert_int_equal(cap->p2, p2);
	assert_int_equal(cap->lc, sizeof(expected));
	assert_memory_equal(cap->data, expected, sizeof(expected));
}

static void
torture_sha256_digestinfo_gate(void **state)
{
	u8 block[256];
	u8 digest[32];
	u8 bad[256];
	size_t i;

	(void)state;
	for (i = 0; i < sizeof(digest); i++)
		digest[i] = (u8)i;
	make_pkcs1_sha256_block(block, sizeof(block), digest);

	assert_int_equal(epass2003_is_pkcs1_sha256_digestinfo(NULL, sizeof(block)), 0);
	assert_int_equal(epass2003_is_pkcs1_sha256_digestinfo(block, sizeof(block)), 1);
	assert_int_equal(epass2003_is_pkcs1_sha256_digestinfo(block, sizeof(block) - 1), 0);

	memcpy(bad, block, sizeof(bad));
	bad[0] = 0x00;
	bad[1] = 0x02;
	assert_int_equal(epass2003_is_pkcs1_sha256_digestinfo(bad, sizeof(bad)), 0);

	memcpy(bad, block, sizeof(bad));
	bad[2] = 0x01;
	assert_int_equal(epass2003_is_pkcs1_sha256_digestinfo(bad, sizeof(bad)), 0);

	memcpy(bad, block, sizeof(bad));
	bad[204 + 1 + 13] = 0x03; /* SHA-256 OID last byte in DigestInfo */
	assert_int_equal(epass2003_is_pkcs1_sha256_digestinfo(bad, sizeof(bad)), 0);

	memcpy(bad, block, sizeof(bad));
	bad[203] = 0x00;
	assert_int_equal(epass2003_is_pkcs1_sha256_digestinfo(bad, sizeof(bad)), 0);
}

static void
torture_set_security_env_selection(void **state)
{
	struct fixture *f = *state;
	sc_security_env_t env = {0};

	env.algorithm = SC_ALGORITHM_RSA;
	env.operation = SC_SEC_OPERATION_SIGN;
	env.key_ref[0] = 0;
	env.key_ref_len = 1;

	/* FIPS RSA sign defers the MSE and records the derived key FID. */
	f->exdata.bFipsCertification = 1;
	assert_int_equal(epass2003_set_security_env(&f->card, &env, 0), SC_SUCCESS);
	assert_int_equal(sim.count, 0);
	assert_int_equal(f->exdata.signMsePending, 1);
	assert_int_equal(f->exdata.signFid, 0x2900);
	assert_int_equal(f->exdata.currAlg, SC_ALGORITHM_RSA);

	/* Key reference is mapped by the existing FID formula. */
	sim.count = 0;
	env.key_ref[0] = 1;
	assert_int_equal(epass2003_set_security_env(&f->card, &env, 0), SC_SUCCESS);
	assert_int_equal(sim.count, 0);
	assert_int_equal(f->exdata.signFid, 0x2920);

	/* Non-FIPS RSA sign keeps the legacy MSE in set_security_env(). */
	sim.count = 0;
	f->exdata.bFipsCertification = 0;
	env.key_ref[0] = 0;
	assert_int_equal(epass2003_set_security_env(&f->card, &env, 0), SC_SUCCESS);
	assert_int_equal(sim.count, 1);
	check_mse(&sim.apdus[0], 0xB8, 0x84, 0x2900);
	assert_int_equal(f->exdata.signMsePending, 0);

	/* FIPS RSA decipher keeps the legacy MSE and is not deferred. */
	sim.count = 0;
	f->exdata.bFipsCertification = 1;
	env.operation = SC_SEC_OPERATION_DECIPHER;
	assert_int_equal(epass2003_set_security_env(&f->card, &env, 0), SC_SUCCESS);
	assert_int_equal(sim.count, 1);
	check_mse(&sim.apdus[0], 0xB8, 0x84, 0x2900);
	assert_int_equal(f->exdata.signMsePending, 0);
}

static void
torture_modern_sign_apdus(void **state)
{
	struct fixture *f = *state;
	u8 block[256];
	u8 digest[32];
	u8 out[512];
	size_t i;
	int r;

	for (i = 0; i < sizeof(digest); i++)
		digest[i] = (u8)(0x10 + i);
	make_pkcs1_sha256_block(block, sizeof(block), digest);

	f->exdata.bFipsCertification = 1;
	f->exdata.currAlg = SC_ALGORITHM_RSA;
	f->exdata.signMsePending = 1;
	f->exdata.signFid = 0x2900;
	sim.count = 0;

	r = epass2003_compute_signature(&f->card, block, sizeof(block), out, sizeof(out));
	assert_int_equal(r, 256);
	assert_int_equal(sim.count, 2);
	assert_int_equal(f->exdata.signMsePending, 0);

	/* Modern MSE: 22 41 B6 with algorithm reference 0x82 and FID. */
	check_mse(&sim.apdus[0], 0xB6, 0x82, 0x2900);

	/* Modern PSO: 2A 9E 9A with only the trailing 32-byte digest. */
	assert_int_equal(sim.apdus[1].ins, 0x2A);
	assert_int_equal(sim.apdus[1].p1, 0x9E);
	assert_int_equal(sim.apdus[1].p2, 0x9A);
	assert_int_equal(sim.apdus[1].lc, 32);
	assert_memory_equal(sim.apdus[1].data, digest, 32);
	assert_int_equal(out[0], 0xA0);
	assert_int_equal(out[255], (u8)(0xA0 + 255));
}

static void
torture_legacy_fallback_and_gating(void **state)
{
	struct fixture *f = *state;
	u8 block[256];
	u8 digest[32];
	u8 out[512];
	size_t i;
	int r;

	for (i = 0; i < sizeof(digest); i++)
		digest[i] = (u8)i;

	/* A non-SHA-256 DigestInfo block falls back to the legacy MSE/PSO. */
	make_pkcs1_sha256_block(block, sizeof(block), digest);
	block[204 + 1 + 13] = 0x03; /* SHA-256 OID last byte */

	f->exdata.bFipsCertification = 1;
	f->exdata.currAlg = SC_ALGORITHM_RSA;
	f->exdata.signMsePending = 1;
	f->exdata.signFid = 0x2920;
	sim.count = 0;

	r = epass2003_compute_signature(&f->card, block, sizeof(block), out, sizeof(out));
	assert_int_equal(r, 256);
	assert_int_equal(sim.count, 2);
	assert_int_equal(f->exdata.signMsePending, 0);
	check_mse(&sim.apdus[0], 0xB8, 0x84, 0x2920);
	assert_int_equal(sim.apdus[1].ins, 0x2A);
	assert_int_equal(sim.apdus[1].p1, 0x80);
	assert_int_equal(sim.apdus[1].p2, 0x86);
	assert_int_equal(sim.apdus[1].lc, sizeof(block));
	assert_memory_equal(sim.apdus[1].data, block, sizeof(block));

	/* Without FIPS certification a valid SHA-256 block stays on legacy. */
	make_pkcs1_sha256_block(block, sizeof(block), digest);
	f->exdata.bFipsCertification = 0;
	f->exdata.signMsePending = 1;
	f->exdata.signFid = 0x2900;
	sim.count = 0;

	r = epass2003_compute_signature(&f->card, block, sizeof(block), out, sizeof(out));
	assert_int_equal(r, 256);
	assert_int_equal(sim.count, 1);
	assert_int_equal(f->exdata.signMsePending, 1);
	assert_int_equal(sim.apdus[0].ins, 0x2A);
	assert_int_equal(sim.apdus[0].p1, 0x80);
	assert_int_equal(sim.apdus[0].p2, 0x86);

	/* No deferred MSE: compute_signature() goes straight to legacy PSO. */
	f->exdata.bFipsCertification = 1;
	f->exdata.signMsePending = 0;
	sim.count = 0;

	r = epass2003_compute_signature(&f->card, block, sizeof(block), out, sizeof(out));
	assert_int_equal(r, 256);
	assert_int_equal(sim.count, 1);
	assert_int_equal(sim.apdus[0].ins, 0x2A);
	assert_int_equal(sim.apdus[0].p1, 0x80);
	assert_int_equal(sim.apdus[0].p2, 0x86);
}

static void
run_sm_wrap_test(sc_context_t *ctx, sc_card_t *card,
		struct sc_apdu *plain, struct sc_apdu *sm, u8 *sm_data,
		u8 *encoded, size_t encoded_len)
{
	int r;

	memset(sm, 0, sizeof(*sm));
	sm->data = sm_data;
	sm->le = plain->le;
	sm->resplen = plain->resplen;
	r = epass2003_sm_wrap_apdu(card, plain, sm);
	assert_int_equal(r, SC_SUCCESS);
	assert_int_equal(plain->cla, 0x0C);
	assert_int_equal(sm->cla, 0x0C);
	assert_int_equal(sm->cse, SC_APDU_CASE_4_SHORT);

	memset(encoded, 0, encoded_len);
	assert_int_equal(sc_apdu2bytes(ctx, sm, SC_PROTO_T1, encoded, encoded_len), SC_SUCCESS);
}

static void
torture_sm_framing(void **state)
{
	sc_context_t *ctx = NULL;
	sc_card_t card = {0};
	epass2003_exdata exdata = {0};
	struct sc_apdu plain, sm;
	u8 sm_data[4096] = {0};
	u8 encoded[4096] = {0};
	u8 mse_data[7] = {0x80, 0x01, 0x82, 0x81, 0x02, 0x29, 0x00};
	u8 digest[32];
	size_t i;

	(void)state;
	assert_int_equal(sc_establish_context(&ctx, "epass2003-test"), SC_SUCCESS);
	assert_non_null(ctx);
	ctx->debug = 0;

	card.ctx = ctx;
	card.drv_data = &exdata;
	exdata.sm = SM_SCP01;
	exdata.smtype = KEY_TYPE_AES;
	exdata.bFipsCertification = 1;
	for (i = 0; i < 16; i++) {
		exdata.sk_enc[i] = (u8)(0x11 + i);
		exdata.sk_mac[i] = (u8)(0x21 + i);
	}

	/* MSE: DO87 only, DO8E, no DO97 -> 35 wire bytes. */
	sc_format_apdu(&card, &plain, SC_APDU_CASE_3_SHORT, 0x22, 0x41, 0xB6);
	plain.data = mse_data;
	plain.lc = sizeof(mse_data);
	plain.datalen = sizeof(mse_data);
	plain.le = 0;
	plain.resplen = 0;

	run_sm_wrap_test(ctx, &card, &plain, &sm, sm_data, encoded, sizeof(encoded));
	assert_int_equal(sm.lc, 29);
	assert_int_equal(sm.datalen, 29);
	assert_memory_equal(sm.data, "\x87\x11\x01", 3);
	assert_int_equal(sm.data[19], 0x8E);
	assert_int_equal(sm.data[20], 0x08);
	assert_int_equal(encoded[0], 0x0C);
	assert_int_equal(encoded[1], 0x22);
	assert_int_equal(encoded[2], 0x41);
	assert_int_equal(encoded[3], 0xB6);
	assert_int_equal(encoded[4], 0x1D);
	assert_memory_equal(encoded + 5, sm.data, 29);
	assert_int_equal(encoded[34], 0x00);

	/* PSO: DO87 with 32-byte digest padded to 48 bytes, DO97 97 01 00
	 * and DO8E -> 70 wire bytes. */
	for (i = 0; i < sizeof(digest); i++)
		digest[i] = (u8)i;
	sc_format_apdu(&card, &plain, SC_APDU_CASE_4_EXT, 0x2A, 0x9E, 0x9A);
	plain.data = digest;
	plain.lc = sizeof(digest);
	plain.datalen = sizeof(digest);
	plain.le = 0;
	plain.resplen = 256;

	memset(sm_data, 0, sizeof(sm_data));
	memset(encoded, 0, sizeof(encoded));
	run_sm_wrap_test(ctx, &card, &plain, &sm, sm_data, encoded, sizeof(encoded));
	assert_int_equal(sm.lc, 64);
	assert_int_equal(sm.datalen, 64);
	assert_memory_equal(sm.data, "\x87\x31\x01", 3);
	assert_memory_equal(sm.data + 51, "\x97\x01\x00", 3);
	assert_int_equal(sm.data[54], 0x8E);
	assert_int_equal(sm.data[55], 0x08);
	assert_int_equal(encoded[0], 0x0C);
	assert_int_equal(encoded[1], 0x2A);
	assert_int_equal(encoded[2], 0x9E);
	assert_int_equal(encoded[3], 0x9A);
	assert_int_equal(encoded[4], 0x40);
	assert_memory_equal(encoded + 5, sm.data, 64);
	assert_int_equal(encoded[69], 0x00);

	sc_release_context(ctx);
}

static void
torture_cmac_iv_kat(void **state)
{
	sc_context_t *ctx = NULL;
	sc_card_t card = {0};
	u8 key[16], iv[16], msg[64], mac[16];
	const u8 expected_multi[16] = {
			0x72, 0xeb, 0xb0, 0x75, 0xc3, 0x44, 0xb6, 0x1d,
			0x34, 0x3e, 0xdb, 0x77, 0x54, 0x55, 0x21, 0x78};
	const u8 expected_short[16] = {
			0x8d, 0xf2, 0x50, 0x81, 0x1b, 0xa4, 0xcb, 0x6d,
			0x4c, 0x70, 0x45, 0xb7, 0x64, 0x12, 0xeb, 0xc8};
	const u8 expected_block[16] = {
			0x74, 0x02, 0xfb, 0xeb, 0x27, 0xdf, 0x4d, 0xb7,
			0x0e, 0x9e, 0xcd, 0x88, 0xfa, 0x47, 0xf7, 0xbf};
	size_t i;

	(void)state;
	assert_int_equal(sc_establish_context(&ctx, "epass2003-test"), SC_SUCCESS);
	assert_non_null(ctx);
	ctx->debug = 0;
	card.ctx = ctx;

	for (i = 0; i < 16; i++) {
		key[i] = (u8)(0x21 + i);
		iv[i] = (u8)(0xA0 + i);
	}

	/* 23-byte DO87 + DO99 response body (two blocks, padded). */
	msg[0] = 0x87;
	msg[1] = 0x11;
	msg[2] = 0x01;
	for (i = 0; i < 16; i++)
		msg[3 + i] = (u8)(0xC0 + i);
	msg[19] = 0x99;
	msg[20] = 0x02;
	msg[21] = 0x90;
	msg[22] = 0x00;
	assert_int_equal(aes128_encrypt_cmac_iv(&card, key, msg, 23, mac, iv), SC_SUCCESS);
	assert_memory_equal(mac, expected_multi, sizeof(expected_multi));

	/* DO99-only body (4 bytes, single padded block). */
	assert_int_equal(aes128_encrypt_cmac_iv(&card, key, msg + 19, 4, mac, iv), SC_SUCCESS);
	assert_memory_equal(mac, expected_short, sizeof(expected_short));

	/* Exact 16-byte body uses K1 rather than K2. */
	for (i = 0; i < 16; i++)
		msg[i] = (u8)(0x30 + i);
	assert_int_equal(aes128_encrypt_cmac_iv(&card, key, msg, 16, mac, iv), SC_SUCCESS);
	assert_memory_equal(mac, expected_block, sizeof(expected_block));

	sc_release_context(ctx);
}

static void
torture_sm_response_mac_fips(void **state)
{
	sc_context_t *ctx = NULL;
	sc_card_t card = {0};
	epass2003_exdata exdata = {0};
	struct sc_apdu sm;
	u8 resp[64];
	u8 resp2[32];
	u8 saved_icv[16];
	const u8 expected_do87_mac[8] = {
			0x72, 0xeb, 0xb0, 0x75, 0xc3, 0x44, 0xb6, 0x1d};
	const u8 expected_do99_mac[8] = {
			0x8d, 0xf2, 0x50, 0x81, 0x1b, 0xa4, 0xcb, 0x6d};
	size_t i;

	(void)state;
	assert_int_equal(sc_establish_context(&ctx, "epass2003-test"), SC_SUCCESS);
	assert_non_null(ctx);
	ctx->debug = 0;

	card.ctx = ctx;
	card.drv_data = &exdata;
	exdata.sm = SM_SCP01;
	exdata.smtype = KEY_TYPE_AES;
	exdata.bFipsCertification = 1;
	for (i = 0; i < 16; i++) {
		exdata.sk_mac[i] = (u8)(0x21 + i);
		exdata.icv_mac[i] = (u8)(0xA0 + i);
	}
	memcpy(saved_icv, exdata.icv_mac, sizeof(saved_icv));

	/* DO87 87 11 01 + 16 cipher bytes, DO99 99 02 90 00, DO8E. */
	resp[0] = 0x87;
	resp[1] = 0x11;
	resp[2] = 0x01;
	for (i = 0; i < 16; i++)
		resp[3 + i] = (u8)(0xC0 + i);
	resp[19] = 0x99;
	resp[20] = 0x02;
	resp[21] = 0x90;
	resp[22] = 0x00;
	resp[23] = 0x8e;
	resp[24] = 0x08;
	memcpy(resp + 25, expected_do87_mac, sizeof(expected_do87_mac));

	memset(&sm, 0, sizeof(sm));
	sm.resp = resp;
	sm.resplen = 33;
	sm.sw1 = 0x90;
	sm.sw2 = 0x00;

	/* Correct response MAC is accepted; ICV chaining value is unchanged. */
	assert_int_equal(epass2003_check_response_mac_and_sw(&card, &sm), 0);
	assert_memory_equal(exdata.icv_mac, saved_icv, sizeof(saved_icv));

	/* Tampered DO8E MAC is rejected. */
	resp[32] ^= 0x01;
	assert_true(epass2003_check_response_mac_and_sw(&card, &sm) != 0);
	resp[32] ^= 0x01;

	/* Tampered response data (DO87 ciphertext) is rejected. */
	resp[5] ^= 0x01;
	assert_true(epass2003_check_response_mac_and_sw(&card, &sm) != 0);
	resp[5] ^= 0x01;

	/* Tampered DO99 content with matching outer SW is rejected by MAC. */
	resp[21] = 0x63;
	resp[22] = 0xc6;
	sm.sw1 = 0x63;
	sm.sw2 = 0xc6;
	assert_true(epass2003_check_response_mac_and_sw(&card, &sm) != 0);
	resp[21] = 0x90;
	resp[22] = 0x00;
	sm.sw1 = 0x90;
	sm.sw2 = 0x00;

	/* DO99 and outer SW mismatch is rejected. */
	sm.sw1 = 0x6a;
	assert_true(epass2003_check_response_mac_and_sw(&card, &sm) != 0);
	sm.sw1 = 0x90;

	/* Missing DO8E is rejected even with otherwise well-formed DO87/DO99. */
	sm.resplen = 23;
	assert_true(epass2003_check_response_mac_and_sw(&card, &sm) != 0);
	sm.resplen = 33;

	/* Malformed DO8E length is rejected. */
	resp[24] = 0x07;
	assert_true(epass2003_check_response_mac_and_sw(&card, &sm) != 0);
	resp[24] = 0x08;

	/* DO99-only protected response (no DO87, 4-byte MAC input) is accepted. */
	resp2[0] = 0x99;
	resp2[1] = 0x02;
	resp2[2] = 0x90;
	resp2[3] = 0x00;
	resp2[4] = 0x8e;
	resp2[5] = 0x08;
	memcpy(resp2 + 6, expected_do99_mac, sizeof(expected_do99_mac));
	sm.resp = resp2;
	sm.resplen = 14;
	sm.sw1 = 0x90;
	sm.sw2 = 0x00;
	assert_int_equal(epass2003_check_response_mac_and_sw(&card, &sm), 0);

	/* Tampered DO99 content with matching outer SW is rejected. */
	resp2[2] = 0x63;
	resp2[3] = 0xc6;
	sm.sw1 = 0x63;
	sm.sw2 = 0xc6;
	assert_true(epass2003_check_response_mac_and_sw(&card, &sm) != 0);

	sc_release_context(ctx);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test_setup_teardown(torture_sha256_digestinfo_gate, setup, teardown),
			cmocka_unit_test_setup_teardown(torture_set_security_env_selection, setup, teardown),
			cmocka_unit_test_setup_teardown(torture_modern_sign_apdus, setup, teardown),
			cmocka_unit_test_setup_teardown(torture_legacy_fallback_and_gating, setup, teardown),
			cmocka_unit_test(torture_sm_framing),
			cmocka_unit_test(torture_cmac_iv_kat),
			cmocka_unit_test(torture_sm_response_mac_fips),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
