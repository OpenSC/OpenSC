/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "libopensc/card-cie.c"
#include "torture.h"

/* Synthetic vectors generated independently with PyCryptodome. */
static const u8 key[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};

static void
test_crypto(void **state)
{
	static const u8 ciphertext[] = {
			0xdf, 0x0b, 0x6c, 0x9c, 0x31, 0xcd, 0x0c, 0xe4,
			0xee, 0xb3, 0x0a, 0x81, 0x67, 0x1a, 0x4f, 0x49};
	static const u8 mac[] = {0xf6, 0x26, 0x37, 0x51, 0x80, 0x06, 0xd7, 0x32};
	u8 out[16];

	assert_int_equal(cie_3des_cbc(*state, key, key, sizeof(key), out, 1), SC_SUCCESS);
	assert_memory_equal(out, ciphertext, sizeof(ciphertext));
	assert_int_equal(cie_3des_cbc(*state, key, ciphertext, sizeof(ciphertext), out, 0), SC_SUCCESS);
	assert_memory_equal(out, key, sizeof(key));
	assert_int_equal(cie_mac(*state, key, key, sizeof(key), out), SC_SUCCESS);
	assert_memory_equal(out, mac, sizeof(mac));
}

static void
test_tlv(void **state)
{
	/* Shape of the real GET DATA response: 70 -> BF A1 01 -> A3 -> 97. */
	u8 data[] = {0x70, 0x0b, 0xbf, 0xa1, 0x01, 0x07, 0xa3, 0x05,
			0x97, 0x03, 0xaa, 0xbb, 0xcc};
	static const u8 indefinite[] = {0x70, 0x80, 0x97, 0x01, 0x41, 0, 0};
	static const u8 apptag[] = {0x5F, 0x20, 0x02, 0xAA, 0xBB};
	static const u8 truncated[] = {0x97, 0x03, 0x01};
	static const u8 eoc[] = {0x00, 0x01, 0x41};
	static const u8 empty[] = {0x97, 0x00};
	const u8 *params;
	size_t plen;
	u8 out[4];
	size_t len = 0, i;

	(void)state;
	for (i = 0; i < sizeof(data); i++)
		assert_null(cie_dh_template(data, i, &plen));
	data[4] = 0x02; /* Wrong SDO reference. */
	assert_null(cie_dh_template(data, sizeof(data), &plen));
	data[4] = 0x01;
	data[6] = 0xA4; /* Wrong template. */
	assert_null(cie_dh_template(data, sizeof(data), &plen));
	data[6] = 0xA3;
	assert_null(cie_dh_template(indefinite, sizeof(indefinite), &plen));
	params = cie_dh_template(data, sizeof(data), &plen);
	assert_non_null(params);
	assert_int_equal(cie_copy_tag(params, plen, 0x97, out, sizeof(out), &len),
			SC_SUCCESS);
	assert_int_equal(len, 3);
	assert_memory_equal(out, data + 10, 3);
	assert_int_equal(cie_copy_tag(params, plen, 0x97, out, 2, &len),
			SC_ERROR_INVALID_DATA);
	assert_int_equal(cie_copy_tag(apptag, sizeof(apptag), 0x5F20, out,
					 sizeof(out), &len),
			SC_SUCCESS);
	assert_int_equal(len, 2);
	assert_memory_equal(out, apptag + 3, 2);
	assert_int_equal(cie_copy_tag(truncated, sizeof(truncated), 0x97, out,
					 sizeof(out), &len),
			SC_ERROR_INVALID_DATA);
	assert_int_equal(cie_copy_tag(eoc, sizeof(eoc), 0x97, out, sizeof(out), &len),
			SC_ERROR_INVALID_DATA);
	assert_int_equal(cie_copy_tag(empty, sizeof(empty), 0x97, out, sizeof(out), &len),
			SC_ERROR_INVALID_DATA);
}

static void
test_dh_secret(void **state)
{
	static const u8 p[] = {0x02, 0xAB, 0xCD, 0xEF};
	/* Values from the DH shared secret, big-endian and padded. */
	static const u8 zero[] = {0x00, 0x00, 0x00, 0x00};
	static const u8 one[] = {0x00, 0x00, 0x00, 0x01};
	static const u8 padded[] = {0x00, 0x00, 0x01, 0x00};
	static const u8 low[] = {0x00, 0x01, 0xAB, 0xCD};
	static const u8 first_byte_one[] = {0x01, 0xAB, 0xCD, 0xEF};
	static const u8 two[] = {0x00, 0x00, 0x00, 0x02};
	static const u8 pm1[] = {0x02, 0xAB, 0xCD, 0xEE};

	(void)state;
	assert_true(cie_secret_is_degenerate(zero, sizeof(zero), p, sizeof(p)));
	assert_true(cie_secret_is_degenerate(one, sizeof(one), p, sizeof(p)));
	assert_false(cie_secret_is_degenerate(two, sizeof(two), p, sizeof(p)));
	assert_false(cie_secret_is_degenerate(padded, sizeof(padded), p, sizeof(p)));
	assert_false(cie_secret_is_degenerate(low, sizeof(low), p, sizeof(p)));
	assert_false(cie_secret_is_degenerate(first_byte_one, sizeof(first_byte_one),
			p, sizeof(p)));
	assert_true(cie_secret_is_degenerate(pm1, sizeof(pm1), p, sizeof(p)));
}

static void
test_complement(void **state)
{
	static const u8 mod[] = {0x02, 0xAB, 0xCD, 0xEF};
	static const u8 n_minus_5[] = {0x02, 0xAB, 0xCD, 0xEA};
	static const u8 five[] = {0x00, 0x00, 0x00, 0x05};
	static const u8 one[] = {0x00, 0x00, 0x00, 0x01};
	u8 v[4] = {0x00, 0x00, 0x00, 0x05};
	u8 hi[4] = {0x02, 0xAB, 0xCD, 0xEE};
	u8 big[4] = {0x7F, 0xFF, 0xFF, 0xFF};

	(void)state;
	/* n - 5 */
	assert_int_equal(cie_complement(mod, sizeof(mod), v), SC_SUCCESS);
	assert_memory_equal(v, n_minus_5, 4);
	/* the operation is an involution */
	assert_int_equal(cie_complement(mod, sizeof(mod), v), SC_SUCCESS);
	assert_memory_equal(v, five, 4);
	/* n - (n - 1) = 1 */
	assert_int_equal(cie_complement(mod, sizeof(mod), hi), SC_SUCCESS);
	assert_memory_equal(hi, one, 4);
	/* a value larger than the modulus is refused */
	assert_int_equal(cie_complement(mod, sizeof(mod), big), SC_ERROR_INTERNAL);
}

static void
test_derive_keys(void **state)
{
	/* SHA-256(ZZ | 00000001) and SHA-256(ZZ | 00000002), computed with hashlib. */
	static const u8 zz[32] = {
			1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
			17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
	static const u8 want_enc[32] = {
			0xc1, 0xf5, 0x12, 0x4b, 0x11, 0x77, 0x70, 0x0e, 0xa2, 0xc0, 0xdb, 0x6d,
			0x9b, 0x1c, 0x0c, 0xfa, 0x37, 0x0a, 0xa9, 0x11, 0x49, 0xfa, 0x1d, 0x94,
			0x92, 0x0a, 0x10, 0x40, 0xf0, 0xcc, 0xd5, 0x4f};
	static const u8 want_mac[32] = {
			0x7b, 0x8d, 0x67, 0x22, 0x30, 0xdf, 0xe6, 0x7b, 0xd5, 0xca, 0xc2, 0xd3,
			0x2f, 0x9f, 0x5c, 0x2d, 0x30, 0x08, 0x79, 0xfe, 0x67, 0xdf, 0x3a, 0xfb,
			0x30, 0x19, 0x77, 0xdd, 0x93, 0x8b, 0x46, 0xa7};
	u8 enc[32], mac[32];

	assert_int_equal(cie_derive_keys(*state, zz, sizeof(zz), enc, mac), SC_SUCCESS);
	assert_memory_equal(enc, want_enc, sizeof(enc));
	assert_memory_equal(mac, want_mac, sizeof(mac));
	assert_int_equal(cie_derive_keys(*state, zz, CIE_MAX_RSA_BYTES + 1, enc, mac),
			SC_ERROR_INVALID_ARGUMENTS);
}

static void
test_sm_callbacks(void **state)
{
	/* DO 81, DO 99 and their padding, as seen by verify_authentication. */
	static const u8 macdata[] = {0x81, 3, 'a', 'b', 'c', 0x99, 2, 0x90, 0,
			0x80, 0, 0, 0, 0, 0, 0};
	static const u8 mac[] = {0xaf, 0xad, 0x95, 0x7c, 0x9f, 0x1f, 0x90, 0x74};
	struct cie_sm sm = {0};
	struct iso_sm_ctx ctx = {0};
	sc_card_t card = {0};
	u8 bad[8];

	card.ctx = *state;
	ctx.priv_data = &sm;
	memcpy(sm.mac, key, sizeof(key));
	sm.ssc[7] = 1;
	assert_int_equal(cie_sm_verify_authentication(&card, &ctx, mac, sizeof(mac),
					 macdata, sizeof(macdata)),
			SC_SUCCESS);
	memcpy(bad, mac, sizeof(bad));
	bad[7] ^= 1;
	assert_int_equal(cie_sm_verify_authentication(&card, &ctx, bad, sizeof(bad),
					 macdata, sizeof(macdata)),
			SC_ERROR_SM_AUTHENTICATION_FAILED);

	/* The SSC advances for the command and again for the response. */
	assert_int_equal(cie_sm_pre_transmit(&card, &ctx, NULL), SC_SUCCESS);
	assert_int_equal(cie_sm_post_transmit(&card, &ctx, NULL), SC_SUCCESS);
	assert_int_equal(sm.ssc[7], 3);
	sm.in_transmit = 0;
	memset(sm.ssc, 0xff, sizeof(sm.ssc));
	cie_ssc_increment(sm.ssc);
	assert_memory_equal(sm.ssc, "\0\0\0\0\0\0\0\0", 8);
}

static void
test_gemalto_atr(void **state)
{
	static const u8 contact[] = {0x3b, 0x7f, 0x94, 0, 0, 0x80, 0x31, 0x80, 0x65, 0xb0,
			0x85, 3, 0, 0xef, 0x12, 0x0f, 0xff, 0x82, 0x90, 0};
	static const u8 cie[] = {0x3b, 0x8f, 0x80, 1, 0x80, 0x31, 0x80, 0x65, 0xb0,
			0x85, 4, 0, 0x11, 0x12, 0x0f, 0xff, 0x82, 0x90, 0, 0x8a};
	static const u8 cie2[] = {0x3b, 0x8f, 0x80, 1, 0x80, 0x31, 0x80, 0x65, 0xb0,
			0x85, 3, 0, 0xef, 0x12, 0x0f, 0xff, 0x82, 0x90, 0, 0x73};
	sc_card_t card = {0};

	(void)state;
	memcpy(card.atr.value, contact, sizeof(contact));
	card.atr.len = sizeof(contact);
	assert_int_equal(cie_family_from_atr(&card), CIE_FAMILY_UNKNOWN);
	memcpy(card.atr.value, cie, sizeof(cie));
	card.atr.len = sizeof(cie);
	assert_int_equal(cie_family_from_atr(&card), CIE_FAMILY_GEMALTO);
	memcpy(card.atr.value, cie2, sizeof(cie2));
	card.atr.len = sizeof(cie2);
	assert_int_equal(cie_family_from_atr(&card), CIE_FAMILY_GEMALTO);
}

static void
test_pin_counters(void **state)
{
	sc_card_t card = {.ctx = *state};
	u8 resp[] = {0x70, 0x14, 0xBF, 0x81, 1, 16, 0xA0, 14, 0x9A, 1, 3, 0x9B, 1, 2,
			0xA1, 6, 0x8C, 4, 0xA0, 0x44, 0x81, 0x44};
	struct sc_pin_cmd_pin pin = {0};

	pin.max_tries = 3;
	pin.tries_left = -1;
	cie_pin_counters(&card, &pin, 2, resp, sizeof(resp));
	assert_int_equal(pin.tries_left, -1);
	cie_pin_counters(&card, &pin, 1, resp, sizeof(resp) - 1);
	assert_int_equal(pin.tries_left, -1);
	resp[13] = 4;
	cie_pin_counters(&card, &pin, 1, resp, sizeof(resp));
	assert_int_equal(pin.tries_left, -1);
	resp[13] = 0;
	cie_pin_counters(&card, &pin, 1, resp, sizeof(resp));
	assert_int_equal(pin.tries_left, 0);
	resp[4] = 2;
	resp[10] = 10;
	resp[13] = 7;
	cie_pin_counters(&card, &pin, 2, resp, sizeof(resp));
	assert_int_equal(pin.max_tries, 10);
	assert_int_equal(pin.tries_left, 7);
}

int
main(void)
{
	sc_context_t ctx = {0};
#ifdef USE_OPENSSL3_LIBCTX
	ossl3ctx_t ossl = {0};
	ctx.ossl3ctx = &ossl;
#endif
	const struct CMUnitTest tests[] = {
			cmocka_unit_test_prestate(test_crypto, &ctx),
			cmocka_unit_test(test_tlv),
			cmocka_unit_test(test_pin_counters),
			cmocka_unit_test(test_dh_secret),
			cmocka_unit_test(test_complement),
			cmocka_unit_test_prestate(test_derive_keys, &ctx),
			cmocka_unit_test_prestate(test_sm_callbacks, &ctx),
			cmocka_unit_test(test_gemalto_atr),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
