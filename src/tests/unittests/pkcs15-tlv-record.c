/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Synthetic record fixtures only: no card data or hardware access. */
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include "libopensc/internal.h"
#include "libopensc/pkcs15.h"
#include "torture.h"

static const u8 pin[] = {
		0x30, 0x21, 0x30, 0x00, 0x30, 0x03, 0x04, 0x01, 0x03,
		0xa1, 0x18, 0x30, 0x16, 0x03, 0x02, 0x02, 0xcc, 0x0a,
		0x01, 0x01, 0x02, 0x01, 0x04, 0x02, 0x01, 0x08, 0x02,
		0x01, 0x08, 0x80, 0x01, 0x01, 0x04, 0x01, 0xff};
#define MAX_TEST_VALUE_LENGTH (MAX_FILE_SIZE / 2 + 1)
static u8 records[3][MAX_TEST_VALUE_LENGTH + 4];
static size_t record_sizes[3], advertised_size, read_offset;
static unsigned record_calls, max_records, continuation_calls;
static int generated_records, read_error, continuation_error, path_count;

static int
mock_select_file(sc_card_t *card, const sc_path_t *path, sc_file_t **out)
{
	*out = sc_file_new();
	assert_non_null(*out);
	(*out)->ef_structure = SC_FILE_EF_LINEAR_VARIABLE_TLV;
	(*out)->size = advertised_size;
	(*out)->record_count = max_records;
	if (generated_records) {
		(*out)->record_length = 256;
	} else {
		for (unsigned i = 0; i < max_records; i++)
			(*out)->record_length = MAX((*out)->record_length, record_sizes[i]);
	}
	return SC_SUCCESS;
}
static int
mock_read_record(sc_card_t *card, unsigned rec, unsigned idx,
		u8 *out, size_t count, unsigned long flags)
{
	size_t n;
	if (idx == 0) {
		record_calls++;
		read_offset = 0;
	}
	assert_int_equal(rec, record_calls);
	assert_int_equal(idx, read_offset);
	assert_int_equal(flags, SC_RECORD_BY_REC_NR);
	assert_true(count <= 256);
	if (read_error)
		return read_error;
	if (rec > max_records)
		return SC_ERROR_RECORD_NOT_FOUND;
	if (idx >= 256) {
		continuation_calls++;
		if (continuation_error)
			return continuation_error;
	}
	if (generated_records) {
		assert_true(count >= 256);
		out[0] = (u8)rec;
		out[1] = 254;
		memset(out + 2, 0xa5, 254);
		return 256;
	}
	n = record_sizes[rec - 1];
	if (idx >= n)
		return 0;
	n -= idx;
	/* Model a successful short read when the caller's buffer is small. */
	if (n > count)
		n = count;
	memcpy(out, records[rec - 1] + idx, n);
	read_offset += n;
	return (int)n;
}
static void
reset_records(void)
{
	memset(records, 0, sizeof(records));
	memset(record_sizes, 0, sizeof(record_sizes));
	advertised_size = 3 * sizeof(pin);
	max_records = 3;
	record_calls = 0;
	read_offset = 0;
	continuation_calls = 0;
	generated_records = 0;
	read_error = 0;
	continuation_error = 0;
	path_count = -1;
	for (unsigned i = 0; i < max_records; i++) {
		records[i][0] = (u8)(i + 1);
		records[i][1] = sizeof(pin);
		memcpy(records[i] + 2, pin, sizeof(pin));
		record_sizes[i] = sizeof(pin) + 2;
	}
}
static void
set_long_record(void)
{
	reset_records();
	max_records = 2;
	advertised_size = 600 + sizeof(pin);
	records[0][1] = 0xff;
	records[0][2] = 0x02;
	records[0][3] = 0x58;
	for (size_t i = 0; i < 600; i++)
		records[0][i + 4] = (u8)(i % 251);
	record_sizes[0] = 604;
}
static int
read_fixture_with_transport(u8 **out, size_t *len,
		int (*transmit)(sc_reader_t *, sc_apdu_t *))
{
	sc_context_t ctx = {0};
	sc_card_t card = {0};
	sc_pkcs15_card_t p15 = {0};
	sc_path_t path = {0};
	struct sc_card_operations card_ops = {0};
	struct sc_reader_operations reader_ops = {0};
	sc_reader_t reader = {0};
	if (transmit)
		card_ops = *sc_get_iso7816_driver()->ops;
	else
		card_ops.read_record = mock_read_record;
	card_ops.select_file = mock_select_file;
	reader_ops.transmit = transmit;
	reader.ops = &reader_ops;
	reader.active_protocol = SC_PROTO_T1;
	reader.max_recv_size = 256;
	card.reader = &reader;
	card.max_recv_size = 256;
	card.ops = &card_ops;
	card.ctx = &ctx;
	p15.card = &card;
	path.count = path_count;
	return sc_pkcs15_read_file(&p15, &path, out, len, 0);
}
static int
read_fixture(u8 **out, size_t *len)
{
	return read_fixture_with_transport(out, len, NULL);
}
static void
check_complete_pin_records(size_t file_size)
{
	int r;
	u8 *out = NULL;
	const u8 *p;
	size_t len = 0;
	sc_context_t ctx = {0};
	sc_card_t card = {0};
	sc_pkcs15_card_t p15 = {0};
	sc_file_t app = {0};
	reset_records();
	advertised_size = file_size;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_SUCCESS);
	assert_int_equal(len, 3 * sizeof(pin));
	assert_int_equal(record_calls, 4);
	card.ctx = &ctx;
	p15.card = &card;
	p15.file_app = &app;
	app.path.len = 2;
	app.path.value[0] = 0x50;
	app.path.value[1] = 0x15;
	p = out;
	for (unsigned i = 0; i < 3; i++) {
		sc_pkcs15_object_t obj = {0};
		r = sc_pkcs15_decode_aodf_entry(&p15, &obj, &p, &len);
		assert_int_equal(r, SC_SUCCESS);
		assert_int_equal(obj.type, SC_PKCS15_TYPE_AUTH_PIN);
		assert_int_equal(((sc_pkcs15_auth_info_t *)obj.data)->attrs.pin.reference, 1);
		free(obj.data);
	}
	assert_int_equal(len, 0);
	free(out);
}
static void
complete_values_without_counting_headers(void **state)
{
	check_complete_pin_records(3 * sizeof(pin));
}
static void
complete_values_beyond_reported_size(void **state)
{
	check_complete_pin_records(sizeof(pin) + 1);
}

static void
complete_values_without_reported_size(void **state)
{
	check_complete_pin_records(0);
}
static void
check_padded_records(size_t header_len)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;
	reset_records();
	for (unsigned i = 0; i < max_records; i++) {
		if (header_len == 4) {
			records[i][1] = 0xff;
			records[i][2] = 0;
			records[i][3] = sizeof(pin);
		}
		memcpy(records[i] + header_len, pin, sizeof(pin));
		memset(records[i] + header_len + sizeof(pin), 0, 5);
		record_sizes[i] = header_len + sizeof(pin) + 5;
	}
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_SUCCESS);
	assert_int_equal(len, max_records * sizeof(pin));
	assert_int_equal(record_calls, max_records + 1);
	for (unsigned i = 0; i < max_records; i++)
		assert_memory_equal(out + i * sizeof(pin), pin, sizeof(pin));
	free(out);
}
static void
complete_padded_short_records(void **state)
{
	check_padded_records(2);
}
static void
complete_padded_extended_records(void **state)
{
	check_padded_records(4);
}
static void
reject_incomplete_record(void **state)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;
	reset_records();
	record_sizes[1]--;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_ERROR_INVALID_TLV_OBJECT);
	assert_null(out);
}
static void
reject_partial_header(void **state)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;
	reset_records();
	record_sizes[0] = 1;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_ERROR_INVALID_TLV_OBJECT);
	assert_null(out);
	reset_records();
	records[0][1] = 0xff;
	record_sizes[0] = 3;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_ERROR_INVALID_TLV_OBJECT);
	assert_null(out);
}
static unsigned iso_record_calls;

static int
mock_record_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	static const struct {
		unsigned record, offset;
	} sequence[] = {
			{1, 0		     },
			{1, 256	       },
			{1, 509	       },
			{2, 0		     },
			{2, sizeof(pin) + 2},
			{3, 0		     },
	};
	unsigned step = iso_record_calls++;
	size_t offset, n, header;

	assert_true(step < ARRAY_SIZE(sequence));
	offset = sequence[step].offset;
	assert_int_equal(apdu->ins, offset ? 0xb3 : 0xb2);
	assert_int_equal(apdu->p1, sequence[step].record);
	assert_int_equal(apdu->p2, 4);
	if (offset) {
		u8 do54[] = {0x54, 0x02, (u8)(offset >> 8), (u8)offset};
		assert_int_equal(apdu->datalen, sizeof(do54));
		assert_memory_equal(apdu->data, do54, sizeof(do54));
	}
	if (apdu->p1 > max_records) {
		apdu->resplen = 0;
		apdu->sw1 = 0x6a;
		apdu->sw2 = 0x83;
		return SC_SUCCESS;
	}
	assert_true(offset <= record_sizes[apdu->p1 - 1]);
	n = record_sizes[apdu->p1 - 1] - offset;
	if (offset) {
		/* Leave room for DO53 in the 256-byte APDU response. */
		n = MIN(n, 253);
		header = n < 128 ? 2 : 3;
		assert_true(header + n <= apdu->resplen);
		apdu->resp[0] = 0x53;
		apdu->resp[1] = header == 2 ? (u8)n : 0x81;
		if (header == 3)
			apdu->resp[2] = (u8)n;
	} else {
		header = 0;
		n = MIN(n, apdu->le);
		assert_true(n <= apdu->resplen);
	}
	memcpy(apdu->resp + header, records[apdu->p1 - 1] + offset, n);
	apdu->resplen = header + n;
	apdu->sw1 = 0x90;
	apdu->sw2 = 0;
	return SC_SUCCESS;
}

static void
complete_long_record_and_following_record(void **state)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;
	set_long_record();
	iso_record_calls = 0;
	r = read_fixture_with_transport(&out, &len, mock_record_transmit);
	assert_int_equal(r, SC_SUCCESS);
	assert_int_equal(len, 600 + sizeof(pin));
	assert_int_equal(iso_record_calls, 6);
	assert_memory_equal(out, records[0] + 4, 600);
	assert_memory_equal(out + 600, pin, sizeof(pin));
	free(out);
}
static void
keep_leading_zero_of_continuation(void **state)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;
	set_long_record();
	records[0][256] = 0;
	iso_record_calls = 0;
	r = read_fixture_with_transport(&out, &len, mock_record_transmit);
	assert_int_equal(r, SC_SUCCESS);
	assert_int_equal(len, 600 + sizeof(pin));
	assert_memory_equal(out, records[0] + 4, 600);
	free(out);
}
static void
reject_truncated_long_record(void **state)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;
	set_long_record();
	record_sizes[0]--;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_ERROR_INVALID_TLV_OBJECT);
	assert_int_equal(record_calls, 1);
	assert_true(continuation_calls > 0);
	assert_null(out);
}
static void
propagate_continuation_error(void **state)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;
	set_long_record();
	continuation_error = SC_ERROR_TRANSMIT_FAILED;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_ERROR_TRANSMIT_FAILED);
	assert_int_equal(record_calls, 1);
	assert_int_equal(continuation_calls, 1);
	assert_null(out);
}
static void
check_maximum_record_file(int (*transmit)(sc_reader_t *, sc_apdu_t *))
{
	int r;
	u8 *out = NULL;
	u8 expected[254];
	size_t len = 0;
	reset_records();
	generated_records = 1;
	max_records = 254;
	advertised_size = max_records * 254;
	iso_record_calls = 0;
	r = read_fixture_with_transport(&out, &len, transmit);
	assert_int_equal(r, SC_SUCCESS);
	assert_int_equal(transmit == NULL ? record_calls : iso_record_calls, 254);
	assert_int_equal(len, 254 * 254);
	assert_true(len <= MAX_FILE_SIZE);
	memset(expected, 0xa5, sizeof(expected));
	for (unsigned i = 0; i < max_records; i++)
		assert_memory_equal(out + i * sizeof(expected), expected, sizeof(expected));
	free(out);
}

static void
complete_maximum_record_file(void **state)
{
	check_maximum_record_file(NULL);
}

static int
mock_maximum_record_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	unsigned rec = ++iso_record_calls;

	assert_true(rec <= 254);
	assert_int_equal(apdu->ins, 0xb2);
	assert_int_equal(apdu->p1, rec);
	assert_int_equal(apdu->p2, 4);
	assert_int_equal(apdu->le, 256);
	assert_true(apdu->resplen >= 256);
	apdu->resp[0] = (u8)rec;
	apdu->resp[1] = 254;
	memset(apdu->resp + 2, 0xa5, 254);
	apdu->resplen = 256;
	apdu->sw1 = 0x90;
	apdu->sw2 = 0;
	return SC_SUCCESS;
}

static void
complete_maximum_record_file_iso(void **state)
{
	check_maximum_record_file(mock_maximum_record_transmit);
}
static void
honor_explicit_value_count(void **state)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;
	reset_records();
	path_count = (int)advertised_size;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_SUCCESS);
	assert_int_equal(len, 3 * sizeof(pin));
	free(out);
	out = NULL;
	reset_records();
	path_count = (int)advertised_size - 1;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_ERROR_INVALID_TLV_OBJECT);
	assert_null(out);
	set_long_record();
	path_count = 599;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_ERROR_INVALID_TLV_OBJECT);
	assert_int_equal(record_calls, 1);
	assert_int_equal(continuation_calls, 0);
	assert_null(out);
}

static void
bound_aggregate_without_explicit_count(void **state)
{
	for (unsigned overflow = 0; overflow <= 1; overflow++) {
		u8 *out = NULL;
		size_t len = 0;
		int r;

		reset_records();
		advertised_size = 0;
		max_records = 2;
		for (unsigned i = 0; i < max_records; i++) {
			size_t value_len = MAX_TEST_VALUE_LENGTH - (i == 1 && !overflow);

			records[i][1] = 0xff;
			records[i][2] = (u8)(value_len >> 8);
			records[i][3] = (u8)value_len;
			memset(records[i] + 4, 0xa5, value_len);
			record_sizes[i] = value_len + 4;
		}
		r = read_fixture(&out, &len);
		if (overflow) {
			assert_int_equal(r, SC_ERROR_INVALID_TLV_OBJECT);
			assert_int_equal(record_calls, 2);
			assert_null(out);
		} else {
			assert_int_equal(r, SC_SUCCESS);
			assert_int_equal(len, MAX_FILE_SIZE);
			assert_int_equal(record_calls, 3);
			for (size_t i = 0; i < len; i++)
				assert_int_equal(out[i], 0xa5);
			free(out);
		}
	}
}

static unsigned apdu_calls, expected_record;

static int
mock_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	apdu_calls++;
	assert_int_equal(apdu->ins, 0xb2);
	assert_int_equal(apdu->p1, expected_record);
	assert_int_equal(apdu->p2, 4);
	assert_true(apdu->resplen >= 1);
	apdu->resp[0] = 0xa5;
	apdu->resplen = 1;
	apdu->sw1 = 0x90;
	apdu->sw2 = 0;
	return SC_SUCCESS;
}

static void
iso_record_number_boundary(void **state)
{
	sc_context_t ctx = {0};
	struct sc_reader_operations reader_ops = {0};
	sc_reader_t reader = {0};
	sc_card_t card = {0};
	struct sc_card_operations *iso = sc_get_iso7816_driver()->ops;
	u8 value;
	int r;

	reader_ops.transmit = mock_transmit;
	reader.ops = &reader_ops;
	reader.active_protocol = SC_PROTO_T1;
	reader.max_recv_size = 256;
	card.reader = &reader;
	card.ctx = &ctx;
	card.ops = iso;
	card.max_recv_size = 256;
	apdu_calls = 0;
	/* Current record and the last permitted record still reach transport. */
	expected_record = 0;
	r = iso->read_record(&card, expected_record, 0, &value, 1, SC_RECORD_BY_REC_NR);
	assert_int_equal(r, 1);
	assert_int_equal(value, 0xa5);
	expected_record = 254;
	r = iso->read_record(&card, expected_record, 0, &value, 1, SC_RECORD_BY_REC_NR);
	assert_int_equal(r, 1);
	assert_int_equal(apdu_calls, 2);
	/* Reserved numbers/identifiers are rejected before an APDU is sent. */
	r = iso->read_record(&card, 255, 0, &value, 1, SC_RECORD_BY_REC_NR);
	assert_int_equal(r, SC_ERROR_INVALID_ARGUMENTS);
	r = iso->read_record(&card, 255, 0, &value, 1, SC_RECORD_BY_REC_ID);
	assert_int_equal(r, SC_ERROR_INVALID_ARGUMENTS);
	r = iso->read_record(&card, 255, 256, &value, 1, SC_RECORD_BY_REC_NR);
	assert_int_equal(r, SC_ERROR_INVALID_ARGUMENTS);
	r = iso->read_record(&card, 256, 0, &value, 1, SC_RECORD_BY_REC_NR);
	assert_int_equal(r, SC_ERROR_INVALID_ARGUMENTS);
	r = iso->read_record(&card, UINT_MAX, 0, &value, 1, SC_RECORD_BY_REC_NR);
	assert_int_equal(r, SC_ERROR_INVALID_ARGUMENTS);
	assert_int_equal(apdu_calls, 2);
}

static unsigned expected_ins, expected_p2;

static int
mock_record_write_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	apdu_calls++;
	assert_int_equal(apdu->ins, expected_ins);
	assert_int_equal(apdu->p1, expected_record);
	assert_int_equal(apdu->p2, expected_p2);
	if (expected_ins == 0xdd)
		fail_msg("Invalid offset record reached transport");
	assert_int_equal(apdu->datalen, 1);
	assert_int_equal(apdu->data[0], 0xa5);
	apdu->resplen = 0;
	apdu->sw1 = 0x90;
	apdu->sw2 = 0;
	return SC_SUCCESS;
}

static void
check_iso_record_write_boundary(unsigned int idx, int update)
{
	const unsigned valid[] = {0, 254};
	const unsigned invalid[] = {255, 256, UINT_MAX};
	const unsigned long flags[] = {SC_RECORD_BY_REC_NR, SC_RECORD_BY_REC_ID};
	sc_context_t ctx = {0};
	struct sc_reader_operations reader_ops = {0};
	sc_reader_t reader = {0};
	sc_card_t card = {0};
	struct sc_card_operations *iso = sc_get_iso7816_driver()->ops;
	const u8 value = 0xa5;
	unsigned valid_calls = 0;
	size_t i, j;
	int r;

	reader_ops.transmit = mock_record_write_transmit;
	reader.ops = &reader_ops;
	reader.active_protocol = SC_PROTO_T1;
	reader.max_send_size = 256;
	card.reader = &reader;
	card.ctx = &ctx;
	card.ops = iso;
	card.max_send_size = 256;
	expected_ins = update ? (idx ? 0xdd : 0xdc) : 0xd2;
	apdu_calls = 0;
	for (j = 0; j < ARRAY_SIZE(flags); j++) {
		expected_p2 = flags[j] & SC_RECORD_BY_REC_NR ? 4 : 0;
		/* Offset coverage checks rejection before encoding or transport. */
		if (idx == 0) {
			for (i = 0; i < ARRAY_SIZE(valid); i++) {
				expected_record = valid[i];
				if (update)
					r = iso->update_record(&card, valid[i], idx, &value, 1, flags[j]);
				else
					r = iso->write_record(&card, valid[i], &value, 1, flags[j]);
				assert_int_equal(r, 1);
				assert_int_equal(apdu_calls, ++valid_calls);
			}
		}
		for (i = 0; i < ARRAY_SIZE(invalid); i++) {
			expected_record = invalid[i];
			if (update)
				r = iso->update_record(&card, invalid[i], idx, &value, 1, flags[j]);
			else
				r = iso->write_record(&card, invalid[i], &value, 1, flags[j]);
			assert_int_equal(r, SC_ERROR_INVALID_ARGUMENTS);
			assert_int_equal(apdu_calls, valid_calls);
		}
	}
}

static void
iso_write_record_number_boundary(void **state)
{
	check_iso_record_write_boundary(0, 0);
}

static void
iso_update_record_number_boundary(void **state)
{
	check_iso_record_write_boundary(0, 1);
}

static void
iso_update_record_offset_number_boundary(void **state)
{
	check_iso_record_write_boundary(256, 1);
}

static size_t updated;

static int
mock_record_update_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	const u8 *data = apdu->data;
	size_t n = apdu->datalen;

	assert_int_equal(apdu->ins, updated ? 0xdd : 0xdc);
	assert_int_equal(apdu->p1, 1);
	assert_int_equal(apdu->p2, 4);
	if (updated) {
		/* DO54 with the offset, then DO53 with the data */
		const u8 header[] = {0x54, 0x02, (u8)(updated >> 8), (u8)updated, 0x53, (u8)(n - 6)};

		assert_true(n > sizeof(header));
		assert_memory_equal(data, header, sizeof(header));
		data += sizeof(header);
		n -= sizeof(header);
	}
	assert_memory_equal(data, records[0] + updated, n);
	updated += n;
	apdu->sw1 = 0x90;
	apdu->sw2 = 0;
	return SC_SUCCESS;
}

static void
iso_update_record_with_offset(void **state)
{
	sc_context_t ctx = {0};
	struct sc_reader_operations reader_ops = {.transmit = mock_record_update_transmit};
	sc_reader_t reader = {.ops = &reader_ops};
	sc_card_t card = {.ctx = &ctx, .reader = &reader, .max_send_size = 255};

	card.ops = sc_get_iso7816_driver()->ops;
	set_long_record();
	/* The second command starts with this byte. It must not be padded. */
	records[0][255] = 0x80;
	updated = 0;
	assert_int_equal(sc_update_record(&card, 1, 0, records[0], 300, SC_RECORD_BY_REC_NR), 300);
	assert_int_equal(updated, 300);
	/* The caller can also set the offset */
	updated = 255;
	assert_int_equal(sc_update_record(&card, 1, 255, records[0] + 255, 8, SC_RECORD_BY_REC_NR), 8);
	assert_int_equal(updated, 263);
}

static void
propagate_read_error(void **state)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;
	reset_records();
	read_error = SC_ERROR_TRANSMIT_FAILED;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_ERROR_TRANSMIT_FAILED);
	assert_null(out);
}

static void
propagate_invalid_record_arguments(void **state)
{
	int r;
	u8 *out = NULL;
	size_t len = 0;

	reset_records();
	read_error = SC_ERROR_INVALID_ARGUMENTS;
	r = read_fixture(&out, &len);
	assert_int_equal(r, SC_ERROR_INVALID_ARGUMENTS);
	assert_int_equal(record_calls, 1);
	assert_null(out);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(complete_values_without_counting_headers),
			cmocka_unit_test(complete_values_beyond_reported_size),
			cmocka_unit_test(complete_values_without_reported_size),
			cmocka_unit_test(complete_padded_short_records),
			cmocka_unit_test(complete_padded_extended_records),
			cmocka_unit_test(reject_incomplete_record),
			cmocka_unit_test(reject_partial_header),
			cmocka_unit_test(complete_long_record_and_following_record),
			cmocka_unit_test(keep_leading_zero_of_continuation),
			cmocka_unit_test(reject_truncated_long_record),
			cmocka_unit_test(propagate_continuation_error),
			cmocka_unit_test(complete_maximum_record_file),
			cmocka_unit_test(complete_maximum_record_file_iso),
			cmocka_unit_test(honor_explicit_value_count),
			cmocka_unit_test(bound_aggregate_without_explicit_count),
			cmocka_unit_test(iso_record_number_boundary),
			cmocka_unit_test(iso_write_record_number_boundary),
			cmocka_unit_test(iso_update_record_number_boundary),
			cmocka_unit_test(iso_update_record_offset_number_boundary),
			cmocka_unit_test(iso_update_record_with_offset),
			cmocka_unit_test(propagate_read_error),
			cmocka_unit_test(propagate_invalid_record_arguments)};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
