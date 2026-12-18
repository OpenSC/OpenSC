/*
 * card-bit4id.c: driver for Bit4id smart cards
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

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "bit4id.h"
#include "libopensc/cardctl.h"
#include "libopensc/cards.h"
#include "libopensc/errors.h"
#include "libopensc/internal.h"
#include "libopensc/log.h"

#define BIT4ID_MAX_PAYLOAD 0xff

#define BIT4ID_PATH_SERIAL "3F0010001003"
#define BIT4ID_PATH_NAME   "3F0014001000"

struct bit4id_drv_data {
	char *card_name;
};

static const u8 bit4id_applet_aid[] = {
		0xa0, 0x00, 0x00, 0x00, 0x77, 0x01, 0x08, 0x00,
		0x07, 0x10, 0x00, 0xfe, 0x00, 0x00, 0x09, 0x00};

static const struct sc_atr_table bit4id_atrs[] = {
		{"3b:ff:18:00:00:81:31:fe:45:00:6b:05:05:20:00:01:21:01:43:4e:53:10:31:80:79",
			NULL,									       NULL, SC_CARD_TYPE_BIT4ID_CNS, 0, NULL},
		{NULL,									 NULL, NULL, 0,			      0, NULL}
};

static struct sc_card_operations *iso_ops;
static struct sc_card_operations bit4id_ops;

static int
bit4id_has_metadata(struct sc_card *card)
{
	static const u8 path[] = {0x14, 0x00, 0x90, 0x01, 0x21, 0x02};
	struct sc_apdu apdu;
	struct bit4id_metadata meta;
	u8 buf[256];
	int found = 0;
	int r;

	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0xA4, 0x04, 0x00);
	apdu.lc = apdu.datalen = sizeof(bit4id_applet_aid);
	apdu.data = bit4id_applet_aid;
	r = sc_transmit_apdu(card, &apdu);
	if (r != SC_SUCCESS || sc_check_sw(card, apdu.sw1, apdu.sw2) != SC_SUCCESS)
		goto out;

	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0xA4, 0x08, 0x00);
	apdu.lc = apdu.datalen = sizeof(path);
	apdu.data = path;
	r = sc_transmit_apdu(card, &apdu);
	if (r != SC_SUCCESS || sc_check_sw(card, apdu.sw1, apdu.sw2) != SC_SUCCESS)
		goto out;

	sc_format_apdu(card, &apdu, SC_APDU_CASE_2_SHORT, 0xB0, 0x00, 0x00);
	apdu.resp = buf;
	apdu.resplen = sizeof(buf);
	apdu.le = sizeof(buf);
	r = sc_transmit_apdu(card, &apdu);
	if (r == SC_SUCCESS && sc_check_sw(card, apdu.sw1, apdu.sw2) == SC_SUCCESS && apdu.resplen > 0 && bit4id_parse_metadata(buf, apdu.resplen, &meta) == SC_SUCCESS && (meta.type & 0x8000) == 0) {
		found = 1;
	}

out:
	sc_format_apdu(card, &apdu, SC_APDU_CASE_1, 0xA4, 0x00, 0x00);
	sc_transmit_apdu(card, &apdu);
	return found;
}

static int
bit4id_match_card(struct sc_card *card)
{
	int type = 0;

	if (_sc_match_atr(card, bit4id_atrs, &type) < 0)
		return 0;

	if (!bit4id_has_metadata(card))
		return 0;

	card->type = type;
	return 1;
}

static int
bit4id_get_card_name(struct sc_card *card, char **name)
{
	sc_path_t path;
	u8 buf[256];
	int r;

	sc_format_path(BIT4ID_PATH_NAME, &path);
	r = sc_select_file(card, &path, NULL);
	if (r != SC_SUCCESS)
		return r;

	r = sc_read_binary(card, 0, buf, sizeof(buf), 0);
	if (r <= 0)
		return SC_ERROR_WRONG_CARD;

	if ((size_t)r >= sizeof(buf))
		r = sizeof(buf) - 1;

	for (size_t i = 0; i < (size_t)r; i++) {
		if (buf[i] == '\0') {
			r = (int)i;
			break;
		}
	}
	while (r > 0 && buf[r - 1] == ' ')
		r--;
	if (r == 0)
		return SC_ERROR_WRONG_CARD;

	buf[r] = '\0';
	for (size_t i = 0; i < (size_t)r; i++) {
		if (!isprint(buf[i]))
			return SC_ERROR_WRONG_CARD;
	}

	*name = strdup((char *)buf);
	return *name ? SC_SUCCESS : SC_ERROR_OUT_OF_MEMORY;
}

static int
bit4id_init(struct sc_card *card)
{
	struct bit4id_drv_data *drv_data;
	unsigned long flags;
	sc_path_t path;
	int r;

	memset(&path, 0, sizeof(path));
	path.type = SC_PATH_TYPE_DF_NAME;
	path.len = sizeof(bit4id_applet_aid);
	memcpy(path.value, bit4id_applet_aid, sizeof(bit4id_applet_aid));

	r = sc_select_file(card, &path, NULL);
	LOG_TEST_RET(card->ctx, r, "Cannot select the Bit4id applet");

	flags = SC_ALGORITHM_RSA_RAW | SC_ALGORITHM_RSA_PAD_NONE | SC_ALGORITHM_RSA_HASH_NONE;

	r = _sc_card_add_rsa_alg(card, 2048, flags, 0);
	LOG_TEST_RET(card->ctx, r, "Cannot add RSA algorithm");

	drv_data = calloc(1, sizeof(*drv_data));
	if (drv_data == NULL)
		return SC_ERROR_OUT_OF_MEMORY;
	card->drv_data = drv_data;

	if (bit4id_get_card_name(card, &drv_data->card_name) == SC_SUCCESS)
		card->name = drv_data->card_name;

	return SC_SUCCESS;
}

static int
bit4id_finish(struct sc_card *card)
{
	struct bit4id_drv_data *drv_data = card->drv_data;

	if (drv_data != NULL) {
		if (card->name == drv_data->card_name)
			card->name = NULL;
		free(drv_data->card_name);
		free(drv_data);
		card->drv_data = NULL;
	}

	return SC_SUCCESS;
}

static int
bit4id_read_binary(struct sc_card *card, unsigned int idx,
		u8 *buf, size_t count, unsigned long *flags)
{
	size_t already_read = 0, requested;
	int r;

	while (1) {
		requested = count - already_read;
		if (requested > BIT4ID_MAX_PAYLOAD)
			requested = BIT4ID_MAX_PAYLOAD;

		r = iso_ops->read_binary(card, idx + (unsigned int)already_read,
				buf + already_read, requested, flags);
		if (r < 0)
			return r;

		already_read += r;
		if (r == 0 || (size_t)r < requested || already_read == count)
			return (int)already_read;
	}
}

static int
bit4id_pin_cmd(struct sc_card *card, struct sc_pin_cmd_data *data)
{
	data->flags |= SC_PIN_CMD_NEED_PADDING;

	if (data->pin1.max_length == 0)
		data->pin1.max_length = 8;
	if (data->pin2.max_length == 0)
		data->pin2.max_length = 8;

	return iso_ops->pin_cmd(card, data);
}

static int
bit4id_restore_security_env(struct sc_card *card, int se_num)
{
	struct sc_apdu apdu;
	int r;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_NORMAL);

	sc_format_apdu(card, &apdu, SC_APDU_CASE_1, 0x22, 0xF3, se_num);

	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");

	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, r, "Card returned error");

	return SC_SUCCESS;
}

static int
bit4id_set_security_env(struct sc_card *card,
		const struct sc_security_env *env, int se_num)
{
	struct sc_apdu apdu;
	u8 data[3];
	int key_id, r;

	(void)se_num;

	if (card == NULL || env == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;

	if (!(env->flags & SC_SEC_ENV_KEY_REF_PRESENT) || env->key_ref_len != 1)
		return SC_ERROR_INVALID_ARGUMENTS;

	key_id = env->key_ref[0];

	r = bit4id_restore_security_env(card, 0x03);
	LOG_TEST_RET(card->ctx, r, "Cannot restore security environment");

	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0xF1, 0);
	switch (env->operation) {
	case SC_SEC_OPERATION_DECIPHER:
	case SC_SEC_OPERATION_SIGN:
		apdu.p2 = 0xB8;
		break;
	default:
		return SC_ERROR_INVALID_ARGUMENTS;
	}

	data[0] = 0x83;
	data[1] = 0x01;
	data[2] = (u8)key_id;
	apdu.lc = apdu.datalen = sizeof(data);
	apdu.data = data;

	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");

	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, r, "Card returned error");

	return SC_SUCCESS;
}

static int
bit4id_raw_rsa(struct sc_card *card,
		const u8 *data, size_t datalen,
		u8 *out, size_t outlen)
{
	struct sc_apdu apdu;
	u8 first[129];
	u8 rbuf[2];
	int r;

	if (data == NULL || out == NULL || datalen != 256)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (outlen < 256)
		return SC_ERROR_BUFFER_TOO_SMALL;

	first[0] = 0x00;
	memcpy(first + 1, data, 128);

	sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0x2A, 0x80, 0x86);
	apdu.cla = 0x10;
	apdu.lc = apdu.datalen = sizeof(first);
	apdu.data = first;
	apdu.resp = rbuf;
	apdu.resplen = sizeof(rbuf);
	apdu.le = 0;

	r = sc_transmit_apdu(card, &apdu);
	sc_mem_clear(first, sizeof(first));
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, r, "Card returned error");

	sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0x2A, 0x80, 0x86);
	apdu.lc = apdu.datalen = 128;
	apdu.data = data + 128;
	apdu.resp = out;
	apdu.resplen = outlen;
	apdu.le = 256;

	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, r, "Card returned error");

	return (int)apdu.resplen;
}

static int
bit4id_compute_signature(struct sc_card *card,
		const u8 *data, size_t datalen,
		u8 *out, size_t outlen)
{
	return bit4id_raw_rsa(card, data, datalen, out, outlen);
}

static int
bit4id_decipher(struct sc_card *card,
		const u8 *crgram, size_t crgram_len,
		u8 *out, size_t outlen)
{
	return bit4id_raw_rsa(card, crgram, crgram_len, out, outlen);
}

static int
bit4id_get_serialnr(struct sc_card *card,
		struct sc_serial_number *serial)
{
	sc_path_t path;
	int r;

	if (serial == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;

	if (card->serialnr.len) {
		memcpy(serial, &card->serialnr, sizeof(*serial));
		return SC_SUCCESS;
	}

	sc_format_path(BIT4ID_PATH_SERIAL, &path);
	r = sc_select_file(card, &path, NULL);
	LOG_TEST_RET(card->ctx, r, "Cannot select serial number file");

	r = sc_read_binary(card, 0, serial->value, sizeof(serial->value), 0);
	if (r < 0)
		return r;

	serial->len = (size_t)r;
	memcpy(&card->serialnr, serial, sizeof(*serial));

	return SC_SUCCESS;
}

static int
bit4id_card_ctl(struct sc_card *card, unsigned long cmd, void *ptr)
{
	switch (cmd) {
	case SC_CARDCTL_GET_SERIALNR:
		return bit4id_get_serialnr(card, (struct sc_serial_number *)ptr);
	default:
		return SC_ERROR_NOT_SUPPORTED;
	}
}

static struct sc_card_driver bit4id_drv = {
		"Bit4id",
		"bit4id",
		&bit4id_ops,
		NULL, 0, NULL};

struct sc_card_driver *
sc_get_bit4id_driver(void)
{
	if (iso_ops == NULL) {
		iso_ops = sc_get_iso7816_driver()->ops;
		memcpy(&bit4id_ops, iso_ops, sizeof(bit4id_ops));

		bit4id_ops.match_card = bit4id_match_card;
		bit4id_ops.init = bit4id_init;
		bit4id_ops.finish = bit4id_finish;
		bit4id_ops.read_binary = bit4id_read_binary;
		bit4id_ops.pin_cmd = bit4id_pin_cmd;
		bit4id_ops.set_security_env = bit4id_set_security_env;
		bit4id_ops.restore_security_env = bit4id_restore_security_env;
		bit4id_ops.compute_signature = bit4id_compute_signature;
		bit4id_ops.decipher = bit4id_decipher;
		bit4id_ops.card_ctl = bit4id_card_ctl;
	}

	return &bit4id_drv;
}
