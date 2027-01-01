/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "libopensc/card-cardos.c"
#include "torture.h"

/* Response returned by the fake reader */
static unsigned int fake_sw;
static const u8 *fake_data;
static size_t fake_data_len;

static int
fake_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	assert_int_equal(apdu->ins, 0xB2);
	assert_true(fake_data_len <= apdu->resplen);
	if (fake_data_len > 0)
		memcpy(apdu->resp, fake_data, fake_data_len);
	apdu->resplen = fake_data_len;
	apdu->sw1 = fake_sw >> 8;
	apdu->sw2 = fake_sw & 0xff;
	return SC_SUCCESS;
}

static void
check_sw(unsigned int sw, int expected)
{
	sc_context_t ctx = {0};
	sc_card_t card = {0};

	card.ctx = &ctx;
	assert_int_equal(sc_get_cardos_driver()->ops->check_sw(&card, sw >> 8, sw & 0xff), expected);
}

static void
test_check_sw_iso7816_fallback(void **state)
{
	check_sw(0x9000, SC_SUCCESS);
	check_sw(0x6282, SC_ERROR_FILE_END_REACHED);
	check_sw(0x63C2, SC_ERROR_PIN_CODE_INCORRECT);
	check_sw(0x6983, SC_ERROR_AUTH_METHOD_BLOCKED);
}

static int
read_record(unsigned int sw, const u8 *data, size_t data_len, u8 *buf, size_t buf_len)
{
	struct sc_reader_operations reader_ops = {0};
	sc_reader_t reader = {0};
	sc_context_t ctx = {0};
	sc_card_t card = {0};

	reader_ops.transmit = fake_transmit;
	reader.ops = &reader_ops;
	reader.ctx = &ctx;
	reader.active_protocol = SC_PROTO_T1;
	card.ctx = &ctx;
	card.reader = &reader;
	card.ops = sc_get_cardos_driver()->ops;

	fake_sw = sw;
	fake_data = data;
	fake_data_len = data_len;
	return card.ops->read_record(&card, 1, 0, buf, buf_len, SC_RECORD_BY_REC_NR);
}

static void
test_read_record_shorter_than_le(void **state)
{
	const u8 record[] = {0x01, 0x02, 0x03};
	u8 buf[16] = {0};

	assert_int_equal(read_record(0x6282, record, sizeof(record), buf, sizeof(buf)), sizeof(record));
	assert_memory_equal(buf, record, sizeof(record));
}

static void
test_read_record_end_of_file_without_data(void **state)
{
	u8 buf[16] = {0};

	assert_int_equal(read_record(0x6282, NULL, 0, buf, sizeof(buf)), SC_ERROR_FILE_END_REACHED);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(test_check_sw_iso7816_fallback),
			cmocka_unit_test(test_read_record_shorter_than_le),
			cmocka_unit_test(test_read_record_end_of_file_without_data),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
