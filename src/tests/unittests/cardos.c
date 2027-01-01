/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "libopensc/card-cardos.c"
#include "torture.h"

#define MODULUS_LEN 128
#define HASH_LEN    20

static u8 sent[MODULUS_LEN];
static size_t sent_len;
static unsigned int sent_count;

static int
mock_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	assert_true(apdu->datalen <= sizeof(sent));
	memcpy(sent, apdu->data, apdu->datalen);
	sent_len = apdu->datalen;
	sent_count++;
	memset(apdu->resp, 0x5a, apdu->resplen);
	apdu->sw1 = 0x90;
	apdu->sw2 = 0x00;
	return SC_SUCCESS;
}

/* Sign with a token that only announces RSA_SIG (0x88) in its TokenInfo */
static int
rsa_sig(const u8 *data, size_t datalen)
{
	struct sc_reader_operations reader_ops = {.transmit = mock_transmit};
	sc_reader_t reader = {.ops = &reader_ops, .max_send_size = 255, .max_recv_size = 256};
	cardos_data_t priv = {.algorithm_ids_in_tokeninfo = {0x88}, .algorithm_ids_in_tokeninfo_count = 1};
	sc_context_t ctx = {0};
	sc_card_t card = {.ctx = &ctx, .reader = &reader, .drv_data = &priv, .max_send_size = 255, .max_recv_size = 256};
	u8 out[MODULUS_LEN];

	card.ops = sc_get_cardos_driver()->ops;
	sent_len = 0;
	sent_count = 0;
	return sc_compute_signature(&card, data, datalen, out, sizeof(out));
}

/* Nothing is left to sign, so nothing may reach the card */
static void
test_rsa_sig_all_zero(void **state)
{
	const u8 data[MODULUS_LEN] = {0};
	size_t len;

	for (len = 1; len <= sizeof(data); len++) {
		assert_int_equal(rsa_sig(data, len), SC_ERROR_INVALID_ARGUMENTS);
		assert_int_equal(sent_count, 0);
	}
}

static void
test_rsa_sig_padding_only(void **state)
{
	u8 data[MODULUS_LEN] = {0x00, 0x01};

	memset(data + 2, 0xff, MODULUS_LEN - 3);
	assert_int_equal(rsa_sig(data, sizeof(data)), SC_ERROR_INVALID_ARGUMENTS);
	assert_int_equal(sent_count, 0);
}

static void
test_rsa_sig_leading_zeros(void **state)
{
	u8 data[MODULUS_LEN] = {0};

	memset(data + MODULUS_LEN - HASH_LEN, 0xa5, HASH_LEN);
	assert_int_equal(rsa_sig(data, sizeof(data)), MODULUS_LEN);
	assert_int_equal(sent_count, 1);
	assert_int_equal(sent_len, HASH_LEN);
	assert_memory_equal(sent, data + MODULUS_LEN - HASH_LEN, HASH_LEN);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(test_rsa_sig_all_zero),
			cmocka_unit_test(test_rsa_sig_padding_only),
			cmocka_unit_test(test_rsa_sig_leading_zeros),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
