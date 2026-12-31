/*
 * card-epki.c: Support for the cv cryptovision ePKI cPKCS-15 applet
 *
 * Based on the former card-jcop.c (IBM BlueZ PKCS#15 applet)
 * Copyright (C) 2003 Chaskiel Grundman <cg2v@andrew.cmu.edu>
 * Copyright (C) 2026 Martin Vogt <mvogt1@gmail.com>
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

/*
 * The driver is read only: files cannot be written, created or deleted
 * and keys cannot be generated. Signing and decryption use the keys on
 * the card.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdlib.h>
#include <string.h>

#include "cardctl.h"
#include "internal.h"

static struct sc_card_operations epki_ops;
static struct sc_card_driver epki_drv = {
		"ePKI cPKCS-15 Applet",
		"epki",
		&epki_ops,
		NULL, 0, NULL};

static const struct sc_card_operations *iso_ops = NULL;

typedef struct epki_private_data {
	struct sc_file *virtmf;

	int has_change_counter;
	size_t change_counter;

	char name[64]; /* card->name points here: "<JavaCard> ePKI <major>.<minor>" */
} epki_private_data_t;

#define DRVDATA(card) ((epki_private_data_t *)((card)->drv_data))

/* A0 00 00 00 63 "PKCS-15" */
static const unsigned char epki_aid[] = {
		0xA0, 0x00, 0x00, 0x00, 'c', 'P', 'K', 'C', 'S', '-', '1', '5'};

static const struct sc_atr_table epki_atrs[] = {
		{"3B:F9:96:00:00:80:31:FE:45:53:43:45:37:20:00:00:20:20:27", NULL, "SmartCafe Expert 7", SC_CARD_TYPE_EPKI, 0, NULL},
		{NULL,						       NULL, NULL,		   0,		      0, NULL}
};

static int
epki_finish(struct sc_card *card)
{
	epki_private_data_t *drvdata = DRVDATA(card);

	if (drvdata) {
		sc_file_free(drvdata->virtmf);
		if (card->name == drvdata->name)
			card->name = NULL;
		free(drvdata);
		card->drv_data = NULL;
	}
	return SC_SUCCESS;
}

/*
 * ATR and AID are shared with other cPKCS-15 applets (e.g. IBM BlueZ).
 * The ePKI applet answers the proprietary GET DATA 80 CA 01 82 with its
 * version in 2 bytes. Refuse the applet if the version is below 2.130.
 */
static int
epki_get_version(struct sc_card *card, u8 *buf, size_t buflen)
{
	sc_apdu_t apdu;
	int rv;

	sc_format_apdu(card, &apdu, SC_APDU_CASE_2_SHORT, 0xCA, 0x01, 0x82);
	apdu.cla = 0x80;
	apdu.resp = buf;
	apdu.resplen = buflen;
	apdu.le = buflen;
	rv = sc_transmit_apdu(card, &apdu);
	if (rv != SC_SUCCESS)
		return 0;
	if (apdu.sw1 != 0x90 || apdu.sw2 != 0x00 || apdu.resplen != 2)
		return 0;
	if (buf[0] < 0x02 || (buf[0] == 0x02 && buf[1] < 0x82)) {
		sc_log(card->ctx, "ePKI version %u.%u < 2.130 (too old)", buf[0], buf[1]);
		return 0;
	}
	sc_log(card->ctx, "ePKI version %u.%u", buf[0], buf[1]);
	return 1;
}

static int
epki_match_card(struct sc_card *card)
{
	u8 version[2];
	int idx;

	/* static ATR check first: no APDU for unrelated cards */
	idx = _sc_match_atr(card, epki_atrs, &card->type);
	if (idx < 0)
		return 0;
	if (iso7816_select_aid(card, epki_aid, sizeof epki_aid, NULL, NULL) != SC_SUCCESS)
		return 0;
	if (!epki_get_version(card, version, sizeof version))
		return 0;
	/* static name for now, epki_init() adds the applet version */
	card->name = epki_atrs[idx].name;
	return 1;
}

static sc_file_t *
epki_new_mf(void)
{
	sc_file_t *mf = sc_file_new();

	if (mf) {
		mf->path = *sc_get_mf_path();
		mf->id = 0x3F00;
		mf->type = SC_FILE_TYPE_DF;
		mf->magic = SC_FILE_MAGIC;
	}
	return mf;
}

/*
 * EF 6378 in the application DF has the layout of the minidriver cardcf
 * file: version, PIN freshness, containers freshness and files freshness,
 * the last two as 16 bit little endian counters. Both counters are
 * combined into the change counter, it is read once per session.
 */
static void
epki_read_change_counter(struct sc_card *card)
{
	epki_private_data_t *drvdata = DRVDATA(card);
	struct sc_path path;
	u8 buf[6];
	int r;

	sc_format_path("6378", &path);
	path.type = SC_PATH_TYPE_FILE_ID;
	r = sc_select_file(card, &path, NULL);
	if (r == SC_SUCCESS)
		r = sc_read_binary(card, 0, buf, sizeof buf, 0);
	if (r != (int)sizeof buf) {
		sc_log(card->ctx, "No change counter: %d", r);
		return;
	}
	drvdata->change_counter = lebytes2ulong(&buf[2]);
	drvdata->has_change_counter = 1;
	sc_log(card->ctx, "Change counter: %zu", drvdata->change_counter);
}

static int
epki_init(struct sc_card *card)
{
	epki_private_data_t *drvdata;
	unsigned long flags;
	u8 version[2];
	const char *javacard;
	int idx, r;

	LOG_FUNC_CALLED(card->ctx);

	r = iso7816_select_aid(card, epki_aid, sizeof epki_aid, NULL, NULL);
	LOG_TEST_RET(card->ctx, r, "Cannot select ePKI applet");

	drvdata = calloc(1, sizeof(epki_private_data_t));
	if (!drvdata)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);

	drvdata->virtmf = epki_new_mf();
	if (!drvdata->virtmf) {
		free(drvdata);
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);
	}

	card->drv_data = drvdata;
	card->cla = 0x00;

	/* Name: JavaCard from the ATR table plus ePKI applet version.
	 * Built here, not in match_card(): OpenSC resets the card after a failed
	 * match and calls finish() only after a successful init(). */
	idx = _sc_match_atr(card, epki_atrs, NULL);
	javacard = idx >= 0 ? epki_atrs[idx].name : "JavaCard";
	if (epki_get_version(card, version, sizeof version))
		snprintf(drvdata->name, sizeof drvdata->name, "%s ePKI %u.%u",
				javacard, version[0], version[1]);
	else
		snprintf(drvdata->name, sizeof drvdata->name, "%s ePKI", javacard);
	card->name = drvdata->name;

	/* the card does raw RSA only, padding is done on the host */
	flags = SC_ALGORITHM_RSA_PAD_NONE | SC_ALGORITHM_RSA_HASH_NONE;
	_sc_card_add_rsa_alg(card, 512, flags, 0);
	_sc_card_add_rsa_alg(card, 768, flags, 0);
	_sc_card_add_rsa_alg(card, 1024, flags, 0);
	_sc_card_add_rsa_alg(card, 2048, flags, 0);
	/* 4096 needs decipher with 512 byte responses, not supported yet */

	card->caps |= SC_CARD_CAP_RNG;

	/* VERIFY without data returns the PIN status and does not count as
	 * a failed attempt. */
	card->caps |= SC_CARD_CAP_ISO7816_PIN_INFO;

	/* ePKI supports extended APDUs, but caps them at 256/256 bytes, so
	 * they bring no round trip gain over short APDUs. */
	card->caps |= SC_CARD_CAP_APDU_EXT;

	epki_read_change_counter(card);

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

/*
 * The applet is selected by AID in init and must stay in its DF:
 * a real SELECT 3F00 leaves it (no FCI, MSE then fails with 6A81),
 * and the application DF 5015 cannot be selected by FID. So 3F00
 * and 5015 are stripped from paths and answered by a virtual MF.
 * The applet has no EF.DIR.
 */
static int
epki_select_file(struct sc_card *card, const struct sc_path *in_path,
		struct sc_file **file_out)
{
	struct sc_path path = *in_path;

	LOG_FUNC_CALLED(card->ctx);

	if (path.aid.len == sizeof epki_aid && memcmp(path.aid.value, epki_aid, sizeof epki_aid) == 0)
		path.aid.len = 0;

	if (path.type == SC_PATH_TYPE_PATH || path.type == SC_PATH_TYPE_FILE_ID) {
		if (path.len >= 2 && memcmp(path.value, "\x3F\x00", 2) == 0) {
			memmove(path.value, path.value + 2, path.len - 2);
			path.len -= 2;
		}
		if (path.type == SC_PATH_TYPE_PATH && path.len >= 2 &&
				memcmp(path.value, "\x50\x15", 2) == 0) {
			memmove(path.value, path.value + 2, path.len - 2);
			path.len -= 2;
		}
		if (path.len >= 2 && memcmp(path.value, "\x2F\x00", 2) == 0)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_FILE_NOT_FOUND);
		if (path.len == 0) {
			sc_file_dup(file_out, DRVDATA(card)->virtmf);
			LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
		}
	}
	LOG_FUNC_RETURN(card->ctx, iso_ops->select_file(card, &path, file_out));
}

/*
 * The security attributes (tag 86) hold one byte per operation:
 * 00 = always, FF = never, otherwise the PKCS#15 authId of the PIN.
 * The applet uses authId 03 for the User PIN (reference 1) and
 * authId 04 for the SO PIN (reference 2).
 */
static const struct {
	u8 auth_id;
	int pin_ref;
} epki_pins[] = {
		{0x03, 1},
		{0x04, 2},
};

/* EF security attribute bytes, unknown positions are -1 */
static const int epki_ef_ops[] = {
		SC_AC_OP_READ, SC_AC_OP_UPDATE, SC_AC_OP_WRITE, -1, -1, SC_AC_OP_DELETE};

static void
epki_add_acl(struct sc_file *file, unsigned int op, u8 auth_id)
{
	size_t i;

	if (auth_id == 0x00) {
		sc_file_add_acl_entry(file, op, SC_AC_NONE, SC_AC_KEY_REF_NONE);
		return;
	}
	if (auth_id == 0xFF) {
		sc_file_add_acl_entry(file, op, SC_AC_NEVER, SC_AC_KEY_REF_NONE);
		return;
	}
	for (i = 0; i < sizeof(epki_pins) / sizeof(epki_pins[0]); i++) {
		if (epki_pins[i].auth_id == auth_id) {
			sc_file_add_acl_entry(file, op, SC_AC_CHV, epki_pins[i].pin_ref);
			return;
		}
	}
	sc_file_add_acl_entry(file, op, SC_AC_UNKNOWN, SC_AC_KEY_REF_NONE);
}

/* map the security attributes (tag 86) of an EF to ACLs */
static void
epki_sec_attr_to_acl(struct sc_file *file)
{
	size_t i;

	if (file->sec_attr_len != sizeof(epki_ef_ops) / sizeof(epki_ef_ops[0]))
		return;
	for (i = 0; i < file->sec_attr_len; i++) {
		if (epki_ef_ops[i] >= 0)
			epki_add_acl(file, epki_ef_ops[i], file->sec_attr[i]);
	}
}

static int
epki_process_fci(struct sc_card *card, struct sc_file *file,
		const u8 *buf, size_t buflen)
{
	int r;

	LOG_FUNC_CALLED(card->ctx);

	r = iso_ops->process_fci(card, file, buf, buflen);
	LOG_TEST_RET(card->ctx, r, "Cannot process FCI");

	/* the ASN tag 0x80 (file size) of a record file does not cover all records */
	if ((file->ef_structure == SC_FILE_EF_LINEAR_VARIABLE ||
			    file->ef_structure == SC_FILE_EF_LINEAR_VARIABLE_TLV) &&
			file->record_length && file->record_count)
		file->size = file->record_length * file->record_count;

	if (file->type != SC_FILE_TYPE_DF) {
		epki_sec_attr_to_acl(file);
	} else {
		/* The DF security attributes (8 bytes) are not decoded yet */
		sc_file_add_acl_entry(file, SC_AC_OP_SELECT, SC_AC_NONE, 0);
		sc_file_add_acl_entry(file, SC_AC_OP_LIST_FILES, SC_AC_NONE, 0);
	}
	LOG_FUNC_RETURN(card->ctx, r);
}

static int
epki_set_security_env(struct sc_card *card, const struct sc_security_env *env_in, int se_num)
{
	const unsigned long flags_required = SC_SEC_ENV_ALG_PRESENT | SC_SEC_ENV_KEY_REF_PRESENT;
	struct sc_security_env env = *env_in;

	LOG_FUNC_CALLED(card->ctx);

	if ((env.flags & flags_required) != flags_required)
		LOG_TEST_RET(card->ctx, SC_ERROR_NOT_SUPPORTED, "MSE needs algorithm and key reference");
	if (env.algorithm != SC_ALGORITHM_RSA)
		LOG_TEST_RET(card->ctx, SC_ERROR_NOT_SUPPORTED, "Only RSA is supported");

	/* The applet expects at least 80 01 <algorithm_ref> 84 <len> <key_ref>,
	 * an additional file reference (81) is accepted. */
	env.flags |= SC_SEC_ENV_ALG_REF_PRESENT;

	LOG_FUNC_RETURN(card->ctx, iso_ops->set_security_env(card, &env, se_num));
}

/*
 * PSO DECIPHER without padding indicator byte, so iso7816_decipher()
 * cannot be used.
 */
static int
epki_decipher(struct sc_card *card, const u8 *crgram, size_t crgram_len,
		u8 *out, size_t outlen)
{
	sc_apdu_t apdu;
	u8 resp[256];
	int r;

	LOG_FUNC_CALLED(card->ctx);

	sc_format_apdu(card, &apdu, SC_APDU_CASE_4, 0x2A, 0x80, 0x86);
	apdu.data = crgram;
	apdu.datalen = crgram_len;
	apdu.lc = crgram_len;
	/* Without extended APDUs a 2048 bit cryptogram (256 bytes) needs command chaining. */
	if (!(card->caps & SC_CARD_CAP_APDU_EXT))
		apdu.flags |= SC_APDU_FLAGS_CHAINING;
	apdu.resp = resp;
	apdu.resplen = sizeof resp;
	apdu.le = sizeof resp;

	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_GOTO_ERR(card->ctx, r, "APDU transmit failed");
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_GOTO_ERR(card->ctx, r, "PSO DECIPHER failed");

	if (apdu.resplen > outlen) {
		r = SC_ERROR_BUFFER_TOO_SMALL;
		goto err;
	}
	memcpy(out, resp, apdu.resplen);
	r = (int)apdu.resplen;
err:
	sc_mem_clear(resp, sizeof resp);
	LOG_FUNC_RETURN(card->ctx, r);
}

/* The card only does raw RSA (PSO DECIPHER), the input is already padded. */
static int
epki_compute_signature(struct sc_card *card, const u8 *data, size_t datalen,
		u8 *out, size_t outlen)
{
	LOG_FUNC_CALLED(card->ctx);
	LOG_FUNC_RETURN(card->ctx, card->ops->decipher(card, data, datalen, out, outlen));
}

static int
epki_read_record(struct sc_card *card, unsigned int rec_nr, unsigned int idx,
		u8 *buf, size_t count, unsigned long flags)
{
	LOG_FUNC_CALLED(card->ctx);

	/* For idx != 0 the applet returns 6A 81 "Function not supported".
	 * Return "No card support" without an APDU round trip: the caller
	 * needs it to advance the record number. */
	if (idx != 0)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_NO_CARD_SUPPORT);

	/* the caller stops at "Record not found" */
	LOG_FUNC_RETURN(card->ctx, iso_ops->read_record(card, rec_nr, 0, buf, count, flags));
}

static int
epki_card_ctl(struct sc_card *card, unsigned long cmd, void *ptr)
{
	epki_private_data_t *drvdata = DRVDATA(card);

	switch (cmd) {
	case SC_CARDCTL_GET_CHANGE_COUNTER:
		if (!drvdata->has_change_counter)
			return SC_ERROR_NOT_SUPPORTED;
		*(size_t *)ptr = drvdata->change_counter;
		return SC_SUCCESS;
	}
	return SC_ERROR_NOT_SUPPORTED;
}

/*
 * The applet has no logout command. Selecting the MF deselects the applet,
 * which resets the PIN status. Select the applet again afterwards.
 */
static int
epki_logout(struct sc_card *card)
{
	struct sc_path path;
	int r;

	LOG_FUNC_CALLED(card->ctx);

	/* Not sc_select_file(): epki_select_file() maps 3F00 to the
	 * virtual MF and sends no APDU. */
	sc_format_path("3F00", &path);
	r = iso_ops->select_file(card, &path, NULL);
	LOG_TEST_RET(card->ctx, r, "Cannot select MF");

	r = iso7816_select_aid(card, epki_aid, sizeof epki_aid, NULL, NULL);
	LOG_FUNC_RETURN(card->ctx, r);
}

/* After a card reset the applet is no longer selected. */
static int
epki_card_reader_lock_obtained(struct sc_card *card, int was_reset)
{
	int r = SC_SUCCESS;

	LOG_FUNC_CALLED(card->ctx);

	if (was_reset > 0)
		r = iso7816_select_aid(card, epki_aid, sizeof epki_aid, NULL, NULL);

	LOG_FUNC_RETURN(card->ctx, r);
}

static struct sc_card_driver *
sc_get_driver(void)
{
	struct sc_card_driver *iso_drv = sc_get_iso7816_driver();

	if (iso_ops == NULL)
		iso_ops = iso_drv->ops;

	epki_ops = *iso_drv->ops;
	epki_ops.match_card = epki_match_card;
	epki_ops.init = epki_init;
	epki_ops.finish = epki_finish;
	epki_ops.select_file = epki_select_file;
	epki_ops.read_record = epki_read_record;
	epki_ops.process_fci = epki_process_fci;
	epki_ops.set_security_env = epki_set_security_env;
	epki_ops.decipher = epki_decipher;
	epki_ops.compute_signature = epki_compute_signature;
	epki_ops.card_ctl = epki_card_ctl;
	epki_ops.logout = epki_logout;
	epki_ops.card_reader_lock_obtained = epki_card_reader_lock_obtained;
	/* read only */
	epki_ops.write_binary = NULL;
	epki_ops.update_binary = NULL;
	epki_ops.erase_binary = NULL;
	epki_ops.write_record = NULL;
	epki_ops.append_record = NULL;
	epki_ops.update_record = NULL;
	epki_ops.delete_record = NULL;
	epki_ops.create_file = NULL;
	epki_ops.delete_file = NULL;
	epki_ops.put_data = NULL;

	return &epki_drv;
}

struct sc_card_driver *
sc_get_epki_driver(void)
{
	return sc_get_driver();
}
