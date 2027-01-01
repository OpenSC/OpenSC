/*
 * tcos-fci.c: bounds checks for TCOS FCI construction
 *
 * Copyright (C) 2026 Manoj Kumar <manoj7ar@gmail.com>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#include "libopensc/internal.h"
#include "torture.h"

/* TCOS V2 ATR from card-tcos.c */
static const u8 tcos_atr[] = {
		0x3B, 0xBA, 0x13, 0x00, 0x81, 0x31, 0x86, 0x5D, 0x00, 0x64,
		0x05, 0x0A, 0x02, 0x01, 0x31, 0x80, 0x90, 0x00, 0x8B};

struct mock_reply {
	const u8 *data;
	size_t len;
};

struct mock_state {
	const struct mock_reply *replies;
	size_t nreplies;
	size_t next;
};

static struct sc_reader_operations mock_ops;
static struct sc_reader_driver mock_drv = {
		"mock",
		"mock",
		&mock_ops,
		NULL};

static int
mock_connect(sc_reader_t *reader)
{
	memcpy(reader->atr.value, tcos_atr, sizeof tcos_atr);
	reader->atr.len = sizeof tcos_atr;
	return SC_SUCCESS;
}

static int
mock_disconnect(sc_reader_t *reader)
{
	(void)reader;
	return SC_SUCCESS;
}

static int
mock_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	struct mock_state *st = reader->drv_data;
	const struct mock_reply *reply;
	size_t body;

	if (st == NULL || st->next >= st->nreplies)
		return SC_ERROR_TRANSMIT_FAILED;

	reply = &st->replies[st->next++];
	if (reply->len < 2)
		return SC_ERROR_TRANSMIT_FAILED;

	apdu->sw1 = reply->data[reply->len - 2];
	apdu->sw2 = reply->data[reply->len - 1];
	body = reply->len - 2;
	if (body > apdu->resplen)
		body = apdu->resplen;
	if (body > 0 && apdu->resp != NULL)
		memcpy(apdu->resp, reply->data, body);
	apdu->resplen = body;
	return SC_SUCCESS;
}

static int
mock_lock(sc_reader_t *reader)
{
	(void)reader;
	return SC_SUCCESS;
}

static int
connect_tcos(sc_context_t **ctx_out, sc_card_t **card_out,
		struct mock_state *st)
{
	sc_context_t *ctx = NULL;
	sc_reader_t *reader;
	int r;

	r = sc_establish_context(&ctx, "tcos-fci");
	if (r != SC_SUCCESS)
		return r;

	while (list_size(&ctx->readers)) {
		sc_reader_t *rdr = list_get_at(&ctx->readers, 0);
		_sc_delete_reader(ctx, rdr);
	}
	if (ctx->reader_driver && ctx->reader_driver->ops->finish)
		ctx->reader_driver->ops->finish(ctx);

	mock_ops.connect = mock_connect;
	mock_ops.disconnect = mock_disconnect;
	mock_ops.transmit = mock_transmit;
	mock_ops.lock = mock_lock;
	mock_ops.unlock = mock_lock;
	ctx->reader_driver = &mock_drv;

	reader = calloc(1, sizeof(*reader));
	assert_non_null(reader);
	reader->driver = &mock_drv;
	reader->ops = &mock_ops;
	reader->drv_data = st;
	reader->name = strdup("mock");
	reader->ctx = ctx;
	reader->max_send_size = 255;
	reader->max_recv_size = 256;
	assert_true(list_append(&ctx->readers, reader) >= 0);

	r = sc_connect_card(reader, card_out);
	if (r != SC_SUCCESS) {
		sc_release_context(ctx);
		return r;
	}
	*ctx_out = ctx;
	return SC_SUCCESS;
}

static void
disconnect_tcos(sc_context_t *ctx, sc_card_t *card)
{
	if (card)
		sc_disconnect_card(card);
	if (ctx)
		sc_release_context(ctx);
}

static void
torture_tcos_create_rejects_long_sec_attr(void **state)
{
	static const u8 sw_ok[] = {0x90, 0x00};
	struct mock_reply replies[] = {
			{sw_ok, sizeof sw_ok}
	     };
	struct mock_state st = {replies, 1, 0};
	sc_context_t *ctx = NULL;
	sc_card_t *card = NULL;
	sc_file_t *file = NULL;
	u8 sec[80];
	int r;

	(void)state;

	assert_int_equal(connect_tcos(&ctx, &card, &st), SC_SUCCESS);
	assert_string_equal(card->driver->short_name, "tcos");

	file = sc_file_new();
	assert_non_null(file);
	file->type = SC_FILE_TYPE_WORKING_EF;
	file->ef_structure = SC_FILE_EF_TRANSPARENT;
	file->id = 0x1234;
	file->size = 16;
	memset(sec, 0xA5, sizeof sec);
	assert_int_equal(sc_file_set_sec_attr(file, sec, sizeof sec), SC_SUCCESS);

	r = sc_create_file(card, file);
	assert_int_equal(r, SC_ERROR_INVALID_DATA);

	sc_file_free(file);
	disconnect_tcos(ctx, card);
}

static void
torture_tcos_create_rejects_long_prop_attr(void **state)
{
	static const u8 sw_ok[] = {0x90, 0x00};
	struct mock_reply replies[] = {
			{sw_ok, sizeof sw_ok}
	     };
	struct mock_state st = {replies, 1, 0};
	sc_context_t *ctx = NULL;
	sc_card_t *card = NULL;
	sc_file_t *file = NULL;
	u8 prop[65];
	int r;

	(void)state;

	assert_int_equal(connect_tcos(&ctx, &card, &st), SC_SUCCESS);

	file = sc_file_new();
	assert_non_null(file);
	file->type = SC_FILE_TYPE_WORKING_EF;
	file->ef_structure = SC_FILE_EF_TRANSPARENT;
	file->id = 0x1234;
	file->size = 16;
	memset(prop, 0x5A, sizeof prop);
	assert_int_equal(sc_file_set_prop_attr(file, prop, sizeof prop), SC_SUCCESS);

	r = sc_create_file(card, file);
	assert_int_equal(r, SC_ERROR_INVALID_DATA);

	sc_file_free(file);
	disconnect_tcos(ctx, card);
}

static void
torture_tcos_create_accepts_short_attrs(void **state)
{
	static const u8 sw_ok[] = {0x90, 0x00};
	struct mock_reply replies[] = {
			{sw_ok, sizeof sw_ok}
	     };
	struct mock_state st = {replies, 1, 0};
	sc_context_t *ctx = NULL;
	sc_card_t *card = NULL;
	sc_file_t *file = NULL;
	u8 sec[24];
	int r;

	(void)state;

	assert_int_equal(connect_tcos(&ctx, &card, &st), SC_SUCCESS);

	file = sc_file_new();
	assert_non_null(file);
	file->type = SC_FILE_TYPE_WORKING_EF;
	file->ef_structure = SC_FILE_EF_TRANSPARENT;
	file->id = 0x1234;
	file->size = 16;
	memset(sec, 0xFF, sizeof sec);
	assert_int_equal(sc_file_set_sec_attr(file, sec, sizeof sec), SC_SUCCESS);

	r = sc_create_file(card, file);
	assert_int_equal(r, SC_SUCCESS);

	sc_file_free(file);
	disconnect_tcos(ctx, card);
}

static void
torture_tcos_select_long_fcp_sec_attr(void **state)
{
	u8 fcp[2 + 4 + 3 + 4 + 2 + 80 + 2];
	static const u8 sw_ok[] = {0x90, 0x00};
	struct mock_reply replies[2];
	struct mock_state st;
	sc_context_t *ctx = NULL;
	sc_card_t *card = NULL;
	sc_file_t *file = NULL;
	sc_path_t path;
	size_t i = 0;
	int r;

	(void)state;

	fcp[i++] = 0x62;
	fcp[i++] = 4 + 3 + 4 + 2 + 80;
	fcp[i++] = 0x80;
	fcp[i++] = 0x02;
	fcp[i++] = 0x00;
	fcp[i++] = 0x10;
	fcp[i++] = 0x82;
	fcp[i++] = 0x01;
	fcp[i++] = 0x01;
	fcp[i++] = 0x83;
	fcp[i++] = 0x02;
	fcp[i++] = 0x12;
	fcp[i++] = 0x34;
	fcp[i++] = 0x86;
	fcp[i++] = 80;
	memset(fcp + i, 0x11, 80);
	i += 80;
	fcp[i++] = 0x90;
	fcp[i++] = 0x00;

	replies[0].data = fcp;
	replies[0].len = i;
	replies[1].data = sw_ok;
	replies[1].len = sizeof sw_ok;
	st.replies = replies;
	st.nreplies = 2;
	st.next = 0;

	assert_int_equal(connect_tcos(&ctx, &card, &st), SC_SUCCESS);

	memset(&path, 0, sizeof path);
	path.type = SC_PATH_TYPE_FILE_ID;
	path.len = 2;
	path.value[0] = 0x12;
	path.value[1] = 0x34;

	r = sc_select_file(card, &path, &file);
	assert_int_equal(r, SC_SUCCESS);
	assert_non_null(file);
	assert_int_equal(file->sec_attr_len, 80);

	r = sc_create_file(card, file);
	assert_int_equal(r, SC_ERROR_INVALID_DATA);

	sc_file_free(file);
	disconnect_tcos(ctx, card);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(torture_tcos_create_rejects_long_sec_attr),
			cmocka_unit_test(torture_tcos_create_rejects_long_prop_attr),
			cmocka_unit_test(torture_tcos_create_accepts_short_attrs),
			cmocka_unit_test(torture_tcos_select_long_fcp_sec_attr),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
