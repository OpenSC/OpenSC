/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "libopensc/card-piv.c"
#include "torture.h"

/* A reader-level fixture exercises the real PIV driver without a physical card. */
static struct {
	unsigned int first_status;
	unsigned int retry_status;
	unsigned int select_status;
	unsigned int authenticate_calls;
	unsigned int select_calls;
	int order[3];
} sim;

static int
sim_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	static const u8 response[] = {0x7C, 0x06, 0x82, 0x04, 0x11, 0x22, 0x33, 0x44};
	static const u8 selected_aid[] = {0x61, 0x06, 0x4F, 0x04, 0x00, 0x00, 0x10, 0x00};
	unsigned int status;

	(void)reader;
	assert_true(sim.authenticate_calls + sim.select_calls < sizeof sim.order / sizeof sim.order[0]);
	if (apdu->ins == 0x87) {
		sim.order[sim.authenticate_calls + sim.select_calls] = 0x87;
		status = sim.authenticate_calls++ ? sim.retry_status : sim.first_status;
		if (status == 0x9000) {
			assert_true(apdu->resplen >= sizeof response);
			memcpy(apdu->resp, response, sizeof response);
			apdu->resplen = sizeof response;
		}
	} else if (apdu->ins == 0xA4) {
		sim.order[sim.authenticate_calls + sim.select_calls] = 0xA4;
		sim.select_calls++;
		status = sim.select_status;
		if (status == 0x9000) {
			assert_true(apdu->resplen >= sizeof selected_aid);
			memcpy(apdu->resp, selected_aid, sizeof selected_aid);
			apdu->resplen = sizeof selected_aid;
		}
	} else {
		fail_msg("Unexpected APDU instruction: 0x%02X", apdu->ins);
		return SC_ERROR_INTERNAL;
	}

	if (status != 0x9000)
		apdu->resplen = 0;
	apdu->sw1 = status >> 8;
	apdu->sw2 = status & 0xFF;
	return SC_SUCCESS;
}

static const struct sc_reader_operations sim_reader_ops = {
		.transmit = sim_transmit,
};

static void
check_general_authentication(unsigned int card_issues, int expected_result,
		unsigned int expected_authenticate_calls, unsigned int expected_select_calls)
{
	sc_context_t ctx = {0};
	sc_reader_t reader = {0};
	sc_card_t card = {0};
	piv_private_data_t priv = {0};
	u8 data[4] = {1, 2, 3, 4};
	u8 out[4] = {0};
	u8 expected_out[4] = {0x11, 0x22, 0x33, 0x44};
	int r;

	reader.ctx = &ctx;
	reader.name = "Simulated reader";
	reader.ops = &sim_reader_ops;
	reader.active_protocol = SC_PROTO_T1;
	card.ctx = &ctx;
	card.reader = &reader;
	card.driver = sc_get_piv_driver();
	card.ops = card.driver->ops;
	card.drv_data = &priv;
	card.max_send_size = 255;
	card.max_recv_size = 256;
	priv.card_issues = card_issues;
	priv.alg_id = 0x07;
	priv.key_ref = 0x9A;

	r = piv_validate_general_authentication(&card, data, sizeof data, out, sizeof out);
	assert_int_equal(r, expected_result);
	assert_int_equal(sim.authenticate_calls, expected_authenticate_calls);
	assert_int_equal(sim.select_calls, expected_select_calls);
	if (r >= 0)
		assert_memory_equal(out, expected_out, sizeof out);
	if (expected_select_calls) {
		assert_int_equal(sim.order[0], 0x87);
		assert_int_equal(sim.order[1], 0xA4);
		if (expected_authenticate_calls == 2)
			assert_int_equal(sim.order[2], 0x87);
	}
	free(priv.aid_der.value);
}

static void
test_initial_success(void **state)
{
	(void)state;
	memset(&sim, 0, sizeof sim);
	sim.first_status = 0x9000;
	check_general_authentication(CI_OTHER_AID_LOSE_STATE, 4, 1, 0);
}

static void
test_reselect_and_retry(void **state)
{
	(void)state;
	memset(&sim, 0, sizeof sim);
	sim.first_status = 0x6D00;
	sim.retry_status = 0x9000;
	sim.select_status = 0x9000;
	check_general_authentication(CI_OTHER_AID_LOSE_STATE, 4, 2, 1);
}

static void
test_no_retry_without_card_issue(void **state)
{
	(void)state;
	memset(&sim, 0, sizeof sim);
	sim.first_status = 0x6D00;
	check_general_authentication(0, SC_ERROR_INS_NOT_SUPPORTED, 1, 0);
}

static void
test_no_retry_for_other_error(void **state)
{
	(void)state;
	memset(&sim, 0, sizeof sim);
	sim.first_status = 0x6982;
	check_general_authentication(CI_OTHER_AID_LOSE_STATE,
			SC_ERROR_SECURITY_STATUS_NOT_SATISFIED, 1, 0);
}

static void
test_stop_after_failed_reselect(void **state)
{
	(void)state;
	memset(&sim, 0, sizeof sim);
	sim.first_status = 0x6D00;
	sim.select_status = 0x6A82;
	check_general_authentication(CI_OTHER_AID_LOSE_STATE, SC_ERROR_NO_CARD_SUPPORT, 1, 1);
}

static void
test_stop_after_failed_retry(void **state)
{
	(void)state;
	memset(&sim, 0, sizeof sim);
	sim.first_status = 0x6D00;
	sim.select_status = 0x9000;
	sim.retry_status = 0x6D00;
	check_general_authentication(CI_OTHER_AID_LOSE_STATE, SC_ERROR_INS_NOT_SUPPORTED, 2, 1);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(test_initial_success),
			cmocka_unit_test(test_reselect_and_retry),
			cmocka_unit_test(test_no_retry_without_card_issue),
			cmocka_unit_test(test_no_retry_for_other_error),
			cmocka_unit_test(test_stop_after_failed_reselect),
			cmocka_unit_test(test_stop_after_failed_retry),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
