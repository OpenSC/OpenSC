/*
 * Driver for SmartCafe Expert 7 with ePKIApplet 2.130.
 *
 * Copyright (C) 2026 Tim Zander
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

#include "internal.h"
#include <stdlib.h>
#include <string.h>

static const u8 epki_atr[] = {
		0x3b, 0xf9, 0x96, 0x00, 0x00, 0x80, 0x31, 0xfe, 0x45,
		0x53, 0x43, 0x45, 0x37, 0x20, 0x00, 0x00, 0x20, 0x20, 0x27};
static const u8 epki_aid[] = {
		0xa0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4b, 0x43, 0x53, 0x2d, 0x31, 0x35};

static int epki_config_bool(sc_card_t *card, const char *option);
static int epki_check_profile(sc_card_t *card);

static int
epki_match_card(sc_card_t *card)
{
	int r, unlock_r;

	/* The platform ATR and the standard AID are not applet-specific.
	 * Also require the observed interface version after selecting the AID.
	 * Detection must not authenticate or change any data on the card. */
	if (card == NULL || card->atr.len != sizeof(epki_atr) ||
			memcmp(card->atr.value, epki_atr, sizeof(epki_atr)) != 0 ||
			!epki_config_bool(card, "enable_profile"))
		return 0;
	r = sc_lock(card);
	if (r < 0)
		return 0;
	/* Keep selection and its interface query in the same transaction. */
	r = iso7816_select_aid(card, epki_aid, sizeof(epki_aid), NULL, NULL);
	if (r == SC_SUCCESS)
		r = epki_check_profile(card);
	unlock_r = sc_unlock(card);
	return r == SC_SUCCESS && unlock_r == SC_SUCCESS;
}

enum epki_operation {
	EPKI_OP_NONE,
	EPKI_OP_SIGN,
	EPKI_OP_SIGN_RAW,
	EPKI_OP_DECIPHER,
};

struct epki_data {
	int signing_enabled;
	int decryption_enabled;
	int raw_rsa_enabled;
	int pin_change_enabled;
	int profile_checked;

	/* Valid only within the current reader transaction. */
	sc_file_t *app_file;
	int pin_verified;
	enum epki_operation operation;
};

static void
epki_clear_selection(struct epki_data *priv)
{
	if (priv == NULL)
		return;
	priv->pin_verified = 0;
	priv->operation = EPKI_OP_NONE;
	sc_file_free(priv->app_file);
	priv->app_file = NULL;
}

/* Matching cards need no configuration; options can disable features. */
static int
epki_config_bool(sc_card_t *card, const char *option)
{
	scconf_block **blocks;
	size_t i, j;
	int enabled = 1;

	if (card->ctx == NULL || card->ctx->conf == NULL)
		return enabled;
	for (i = 0; card->ctx->conf_blocks[i]; i++) {
		blocks = scconf_find_blocks(card->ctx->conf, card->ctx->conf_blocks[i],
				"card_driver", "epki");
		if (blocks == NULL)
			continue;
		for (j = 0; blocks[j]; j++)
			enabled = scconf_get_bool(blocks[j], option, enabled);
		free(blocks);
	}
	return enabled;
}

static int
epki_check_profile(sc_card_t *card)
{
	static const u8 interface_version[] = {0x02, 0x82};
	sc_apdu_t apdu;
	/* Keep room to detect a reply longer than the requested version. */
	u8 version[sizeof(interface_version) + 1];
	int r;

	/* The profile query was confirmed on the card with the vendor
	 * middleware. Other interface versions are not supported. */
	sc_format_apdu(card, &apdu, SC_APDU_CASE_2_SHORT, 0xca, 0x01, 0x82);
	apdu.cla = 0x80;
	apdu.le = sizeof(interface_version);
	apdu.resp = version;
	apdu.resplen = sizeof(version);
	apdu.flags |= SC_APDU_FLAGS_NO_RETRY_WL | SC_APDU_FLAGS_NO_GET_RESP;
	r = sc_transmit_apdu(card, &apdu);
	if (r < 0)
		return r;
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	if (r < 0)
		return r;
	if (apdu.resplen != sizeof(interface_version) ||
			memcmp(version, interface_version, sizeof(interface_version)) != 0)
		return SC_ERROR_INVALID_CARD;
	return SC_SUCCESS;
}

static int
epki_finish(sc_card_t *card)
{
	if (card != NULL) {
		epki_clear_selection(card->drv_data);
		free(card->drv_data);
		card->drv_data = NULL;
	}
	return SC_SUCCESS;
}

static int
epki_init(sc_card_t *card)
{
	struct epki_data *priv;
	unsigned long algorithm_flags;
	int r, signing, decryption, pin_change;

	/* OpenSC may initialize a forced driver even after match_card failed. */
	if (epki_match_card(card) != 1)
		return SC_ERROR_INVALID_CARD;
	card->name = "SmartCafe Expert 7 (ePKIApplet 2.130)";
	card->type = SC_CARD_TYPE_EPKI;
	card->cla = 0x00;
	card->drv_data = NULL;
	signing = epki_config_bool(card, "enable_local_signing");
	decryption = epki_config_bool(card, "enable_local_decryption");
	pin_change = epki_config_bool(card, "enable_local_pin_change");
	if (!signing && !decryption && !pin_change)
		return SC_SUCCESS;
	priv = calloc(1, sizeof(*priv));
	if (priv == NULL)
		return SC_ERROR_OUT_OF_MEMORY;
	card->drv_data = priv;
	priv->signing_enabled = signing;
	priv->decryption_enabled = decryption;
	priv->pin_change_enabled = pin_change;
	priv->profile_checked = 1;
	/* PIN management alone must not advertise a private-key primitive. */
	if (!signing && !decryption)
		return SC_SUCCESS;
	/* OpenSC supplies DigestInfo; the applet supplies type-1 RSA padding.
	 * The additional raw signature primitive allows the shared software
	 * encoder to implement PSS, including explicit hash/MGF/salt parameters.
	 * Raw decipher also uses the shared software encoding layer. Its
	 * security environment is distinct from either signature operation.
	 */
	algorithm_flags = signing ? SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01 | SC_ALGORITHM_RSA_HASH_NONE : 0;
	priv->raw_rsa_enabled = signing && epki_config_bool(card, "enable_raw_rsa_signing");
	if (priv->raw_rsa_enabled || decryption)
		algorithm_flags |= SC_ALGORITHM_RSA_RAW;
	r = _sc_card_add_rsa_alg(card, 2048, algorithm_flags, 0);
	if (r < 0) {
		epki_finish(card);
		return r;
	}
	if (priv->raw_rsa_enabled || decryption) {
		/* The checked 0282 profile supports extended APDUs. Only the
		 * 256-byte RSA inputs need one; keep public read sizes
		 * bounded to the previous short-response limit.
		 */
		card->caps |= SC_CARD_CAP_APDU_EXT;
		card->max_send_size = 256;
		card->max_recv_size = 256;
	}
	return SC_SUCCESS;
}

/* Cache/application authentication belongs to one uninterrupted PC/SC
 * transaction. Another client may select a different app after any unlock,
 * even when the card was not reset. After reset, verify the profile again
 * before sending another PIN; a reset is not a permanent driver failure. */
static int
epki_reader_lock_obtained(sc_card_t *card, int was_reset)
{
	struct epki_data *priv = card->drv_data;
	if (priv != NULL) {
		epki_clear_selection(priv);
		if (was_reset > 0)
			priv->profile_checked = 0;
	}
	return SC_SUCCESS;
}

static int
epki_select_application(sc_card_t *card, sc_file_t **file_out)
{
	const struct sc_card_operations *iso = sc_get_iso7816_driver()->ops;
	struct epki_data *priv = card->drv_data;
	sc_path_t selected = {0};
	sc_file_t *file = NULL;
	int r;

	/* A real AID SELECT may clear the applet's PIN/security state. */
	epki_clear_selection(priv);
	selected.type = SC_PATH_TYPE_DF_NAME;
	selected.len = sizeof(epki_aid);
	memcpy(selected.value, epki_aid, sizeof(epki_aid));
	r = iso->select_file(card, &selected, &file);
	if (r < 0)
		goto done;
	if (priv != NULL) {
		if (file == NULL) {
			r = SC_ERROR_UNKNOWN_DATA_RECEIVED;
			goto done;
		}
		if (file_out == NULL) {
			priv->app_file = file;
			return SC_SUCCESS;
		}
		sc_file_dup(&priv->app_file, file);
		if (priv->app_file == NULL) {
			r = SC_ERROR_OUT_OF_MEMORY;
			goto done;
		}
	}
	if (file_out != NULL) {
		*file_out = file;
		file = NULL;
	}
done:
	sc_file_free(file);
	return r;
}

static int
epki_select_file(sc_card_t *card, const sc_path_t *path, sc_file_t **file_out)
{
	static const u8 app_path[] = {0x3f, 0x00, 0x50, 0x15};
	const struct sc_card_operations *iso = sc_get_iso7816_driver()->ops;
	struct epki_data *priv;
	sc_path_t selected = {0};
	sc_file_t *selected_file = NULL;
	int r, app_path_match, app_aid_match, child;

	if (card == NULL || path == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;
	priv = card->drv_data;
	if (priv != NULL) {
		/* Lock before consulting the cache; the new-transaction callback
		 * invalidates it if an outer transaction has ended. */
		r = sc_lock(card);
		if (r < 0)
			return r;
		priv->operation = EPKI_OP_NONE;
	}
	app_path_match = path->type == SC_PATH_TYPE_PATH && path->aid.len == 0 &&
			 (path->len == sizeof(app_path) || path->len == sizeof(app_path) + 2) &&
			 memcmp(path->value, app_path, sizeof(app_path)) == 0;
	app_aid_match = path->type == SC_PATH_TYPE_DF_NAME && path->aid.len == 0 &&
			path->len == sizeof(epki_aid) &&
			memcmp(path->value, epki_aid, sizeof(epki_aid)) == 0;
	child = app_path_match && path->len > sizeof(app_path);

	/* The applet exposes 3F00/5015 by AID, not by FID. Keep all other
	 * paths delegated, but never retain authentication across them. */
	if (!app_path_match && !app_aid_match) {
		epki_clear_selection(priv);
		r = iso->select_file(card, path, file_out);
		goto done;
	}

	/* Re-selecting the applet clears PIN verification. Keep it selected
	 * only when an authenticated caller is still in the same transaction. */
	if (priv != NULL && priv->pin_verified && priv->app_file != NULL) {
		if (!child && file_out != NULL) {
			sc_file_dup(&selected_file, priv->app_file);
			if (selected_file == NULL) {
				r = SC_ERROR_OUT_OF_MEMORY;
				goto done;
			}
		}
		r = SC_SUCCESS;
	} else {
		r = epki_select_application(card, child || file_out == NULL ? NULL : &selected_file);
		if (r < 0)
			goto done;
	}

	if (child) {
		selected = *path;
		selected.type = SC_PATH_TYPE_FILE_ID;
		selected.len = 2;
		memcpy(selected.value, path->value + sizeof(app_path), 2);
		r = iso->select_file(card, &selected, &selected_file);
		if (r < 0)
			goto done;
		/* Only a known EF leaves the application's DF current. A child
		 * DF, unknown file type or absent FCI cannot justify reusing it. */
		if (selected_file == NULL ||
				(selected_file->type != SC_FILE_TYPE_WORKING_EF &&
						selected_file->type != SC_FILE_TYPE_INTERNAL_EF))
			epki_clear_selection(priv);
	}
	if (file_out != NULL) {
		*file_out = selected_file;
		selected_file = NULL;
	}

done:
	if (r < 0)
		epki_clear_selection(priv);
	sc_file_free(selected_file);
	if (priv != NULL)
		sc_unlock(card);
	return r;
}

static int
epki_public_read_result(sc_card_t *card, int r)
{
	struct epki_data *priv = card->drv_data;
	if (r < 0) {
		epki_clear_selection(priv);
		if (priv != NULL && (r == SC_ERROR_CARD_RESET ||
						    r == SC_ERROR_READER_REATTACHED || r == SC_ERROR_CARD_REMOVED))
			priv->profile_checked = 0;
	}
	return r;
}

static int
epki_read_binary(sc_card_t *card, unsigned int idx, u8 *buf,
		size_t count, unsigned long *flags)
{
	const struct sc_card_operations *iso = sc_get_iso7816_driver()->ops;
	return epki_public_read_result(card, iso->read_binary(card, idx, buf, count, flags));
}

static int
epki_read_record(sc_card_t *card, unsigned int rec_nr, unsigned int idx,
		u8 *buf, size_t count, unsigned long flags)
{
	const struct sc_card_operations *iso = sc_get_iso7816_driver()->ops;
	return epki_public_read_result(card, iso->read_record(card, rec_nr, idx, buf, count, flags));
}

/* Caller validates the complete request before any I/O and keeps the
 * application selected within one transaction. Never retain a PIN. */
static int
epki_send_pin(sc_card_t *card, unsigned ins, unsigned p1,
		const struct sc_pin_cmd_pin *pin, int *tries_left)
{
	sc_apdu_t apdu;
	u8 padded_pin[8];
	int r;

	memset(padded_pin, 0xff, sizeof(padded_pin));
	memcpy(padded_pin, pin->data, pin->len);
	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, ins, p1, 0x01);
	apdu.cla = 0x00;
	apdu.data = padded_pin;
	apdu.datalen = apdu.lc = sizeof(padded_pin);
	apdu.flags |= SC_APDU_FLAGS_NO_RETRY_WL | SC_APDU_FLAGS_NO_GET_RESP;
	r = sc_transmit_apdu(card, &apdu);
	sc_mem_clear(padded_pin, sizeof(padded_pin));
	if (r < 0) {
		epki_clear_selection(card->drv_data);
		return r;
	}
	if (ins == 0x20 && apdu.sw1 == 0x63 && (apdu.sw2 & 0xf0) == 0xc0) {
		*tries_left = apdu.sw2 & 0x0f;
		return SC_ERROR_PIN_CODE_INCORRECT;
	}
	return sc_check_sw(card, apdu.sw1, apdu.sw2);
}

static int
epki_valid_pin(const struct sc_pin_cmd_pin *pin)
{
	return pin->data != NULL && pin->len >= 4 && pin->len <= 8 &&
	       pin->encoding == SC_PIN_ENCODING_ASCII;
}

static int
epki_pin_cmd(sc_card_t *card, struct sc_pin_cmd_data *data)
{
	struct epki_data *priv = card != NULL ? card->drv_data : NULL;
	int r, change;

	if (priv == NULL)
		return SC_ERROR_NOT_SUPPORTED;
	if (data == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;
	data->pin1.tries_left = -1;
	data->pin1.logged_in = SC_PIN_STATE_UNKNOWN;
	change = data->cmd == SC_PIN_CMD_CHANGE;
	if (change) {
		data->pin2.tries_left = -1;
		data->pin2.logged_in = SC_PIN_STATE_UNKNOWN;
	}
	/* No empty VERIFY probes, pinpad/implicit commands, other PIN roles or
	 * unblock. PIN change has its own opt-in, independent of cryptography. */
	if ((data->cmd != SC_PIN_CMD_VERIFY && !change) ||
			(change && (!priv->pin_change_enabled || data->puk_reference != 0)) ||
			data->pin_type != SC_AC_CHV ||
			data->pin_reference != 1 || data->apdu != NULL ||
			(data->flags & ~SC_PIN_CMD_NEED_PADDING) != 0 ||
			(!change && (data->pin2.data != NULL || data->pin2.len != 0)))
		return SC_ERROR_NOT_SUPPORTED;
	if (!epki_valid_pin(&data->pin1) || (change && !epki_valid_pin(&data->pin2)))
		return SC_ERROR_INVALID_ARGUMENTS;
	/* sc_pin_cmd suppresses ordinary debugging; PIN-level debugging remains
	 * enabled and can log the full APDU. Refuse before copying a PIN. */
	if (card->ctx == NULL || card->ctx->debug != 0)
		return SC_ERROR_NOT_ALLOWED;

	/* Acquire the transaction before the final state check: a reconnect
	 * discovered by sc_lock must invalidate the profile before PIN I/O. */
	r = sc_lock(card);
	if (r < 0)
		return r;
	if (priv->app_file == NULL) {
		r = epki_select_application(card, NULL);
		if (r < 0) {
			sc_unlock(card);
			return r;
		}
	}
	if (!priv->profile_checked) {
		r = epki_check_profile(card);
		if (r < 0) {
			epki_clear_selection(priv);
			sc_unlock(card);
			return r;
		}
		priv->profile_checked = 1;
	}
	/* One VERIFY per caller request. No implicit retry, PIN retention or
	 * per-connection attempt latch: OpenSC owns its PIN-cache policy. */
	priv->pin_verified = 0;
	priv->operation = EPKI_OP_NONE;
	r = epki_send_pin(card, 0x20, 0x00, &data->pin1, &data->pin1.tries_left);
	if (change) {
		/* Vendor-derived 0282 binding: old PIN is verified separately.
		 * CHANGE contains the prepared new PIN only, with no response Le.
		 * Never fall back to old+new framing or retry a write. */
		if (r == SC_SUCCESS)
			r = epki_send_pin(card, 0x24, 0x01, &data->pin2, NULL);
		epki_clear_selection(priv);
	} else if (r == SC_SUCCESS) {
		priv->pin_verified = 1;
		data->pin1.logged_in = SC_PIN_STATE_LOGGED_IN;
	}
	sc_unlock(card);
	return r;
}

/* OpenSC PKCS#11 uses software-only C_Logout. Other callers of sc_logout
 * need a real card operation: reselecting this applet clears its PIN state,
 * as observed during login testing. Never invent an unverified logout APDU. */
static int
epki_logout(sc_card_t *card)
{
	struct epki_data *priv = card != NULL ? card->drv_data : NULL;
	int r;

	if (priv == NULL)
		return SC_ERROR_NOT_SUPPORTED;
	r = sc_lock(card);
	if (r < 0) {
		epki_clear_selection(priv);
		return r;
	}
	r = epki_select_application(card, NULL);
	sc_unlock(card);
	return r;
}

static int
epki_transmit_security_apdu(sc_card_t *card, sc_apdu_t *apdu)
{
	struct epki_data *priv = card->drv_data;
	int r = sc_transmit_apdu(card, apdu);

	if (r < 0) {
		epki_clear_selection(priv);
		return r;
	}
	r = sc_check_sw(card, apdu->sw1, apdu->sw2);
	if (r == SC_ERROR_SECURITY_STATUS_NOT_SATISFIED)
		priv->pin_verified = 0;
	return r;
}

static int
epki_set_security_env(sc_card_t *card,
		const struct sc_security_env *env, int se_num)
{
	struct epki_data *priv = card != NULL ? card->drv_data : NULL;
	u8 mse[] = {0x84, 0x01, 0x00, 0x80, 0x01, 0x00};
	const unsigned long required = SC_SEC_ENV_ALG_PRESENT | SC_SEC_ENV_KEY_REF_PRESENT;
	const unsigned long supported = SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01 | SC_ALGORITHM_RSA_HASH_NONE;
	sc_apdu_t apdu;
	size_t i;
	int r, raw, signing, decryption;

	if (priv == NULL)
		return SC_ERROR_NOT_SUPPORTED;
	priv->operation = EPKI_OP_NONE;
	if (env == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;
	raw = env->algorithm_flags == SC_ALGORITHM_RSA_PAD_NONE;
	signing = env->operation == SC_SEC_OPERATION_SIGN && priv->signing_enabled &&
		  (env->algorithm_flags == supported || (raw && priv->raw_rsa_enabled));
	decryption = env->operation == SC_SEC_OPERATION_DECIPHER && priv->decryption_enabled && raw;
	if (se_num != 0 || (!signing && !decryption) ||
			env->algorithm != SC_ALGORITHM_RSA || env->key_size_bits != 2048 ||
			(env->flags & required) != required ||
			(env->flags & ~(required | SC_SEC_ENV_FILE_REF_PRESENT)) != 0 ||
			env->key_ref_len != 1 || env->key_ref[0] == 0)
		return SC_ERROR_NOT_SUPPORTED;
	/* PKCS#15 supplies the final FID of observed path 3F00/5015. The
	 * applet uses the explicit key reference, not a separate key file. */
	if ((env->flags & SC_SEC_ENV_FILE_REF_PRESENT) &&
			(env->file_ref.type != SC_PATH_TYPE_FILE_ID || env->file_ref.len != 2 ||
					env->file_ref.aid.len != 0 || env->file_ref.value[0] != 0x50 ||
					env->file_ref.value[1] != 0x15))
		return SC_ERROR_NOT_SUPPORTED;
	for (i = 0; i < SC_SEC_ENV_MAX_PARAMS; i++)
		if (env->params[i].param_type || env->params[i].value || env->params[i].value_len)
			return SC_ERROR_NOT_SUPPORTED;
	mse[2] = env->key_ref[0];
	r = sc_lock(card);
	if (r < 0)
		return r;
	if (!priv->pin_verified) {
		sc_unlock(card);
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	}
	/* The decipher CRT is independently established for this profile.
	 * Do not reuse a signing environment for private-key decryption. */
	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0x41, signing ? 0xb6 : 0xb8);
	apdu.cla = 0x00;
	apdu.data = mse;
	apdu.datalen = apdu.lc = sizeof(mse);
	apdu.flags |= SC_APDU_FLAGS_NO_RETRY_WL | SC_APDU_FLAGS_NO_GET_RESP;
	/* This call sends MSE once. Failure leaves no usable environment; a
	 * later caller may begin a new operation with a fresh MSE. */
	r = epki_transmit_security_apdu(card, &apdu);
	if (r == SC_SUCCESS)
		priv->operation = decryption ? EPKI_OP_DECIPHER : raw ? EPKI_OP_SIGN_RAW
								      : EPKI_OP_SIGN;
	sc_unlock(card);
	return r;
}

static int
epki_perform_rsa(sc_card_t *card, int signing, const u8 *input,
		size_t input_len, u8 *output, size_t output_len)
{
	struct epki_data *priv = card != NULL ? card->drv_data : NULL;
	sc_apdu_t apdu;
	u8 response[256];
	int r, raw;

	if (priv == NULL || !(signing ? priv->signing_enabled : priv->decryption_enabled))
		return SC_ERROR_NOT_SUPPORTED;
	/* Lower-layer response logs could contain decrypted key material. */
	if (!signing && (card->ctx == NULL || card->ctx->debug != 0))
		return SC_ERROR_NOT_ALLOWED;
	r = sc_lock(card);
	if (r < 0)
		return r;
	/* Lock before inspecting the prepared operation: a new transaction
	 * or a card reset can invalidate authentication and MSE state. */
	if (!priv->pin_verified) {
		r = SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
		goto done;
	}
	if (signing ? (priv->operation != EPKI_OP_SIGN && priv->operation != EPKI_OP_SIGN_RAW)
		    : priv->operation != EPKI_OP_DECIPHER) {
		r = SC_ERROR_NOT_ALLOWED;
		goto done;
	}
	raw = priv->operation != EPKI_OP_SIGN;
	if (signing && raw && !priv->raw_rsa_enabled) {
		r = SC_ERROR_NOT_SUPPORTED;
		goto done;
	}
	if (input == NULL || output == NULL ||
			(raw ? input_len != sizeof(response) : input_len == 0 || input_len > sizeof(response) - 11)) {
		r = SC_ERROR_INVALID_ARGUMENTS;
		goto done;
	}
	if (output_len < sizeof(response)) {
		r = SC_ERROR_BUFFER_TOO_SMALL;
		goto done;
	}
	priv->operation = EPKI_OP_NONE;
	sc_format_apdu(card, &apdu, raw ? SC_APDU_CASE_4_EXT : SC_APDU_CASE_4_SHORT,
			0x2a, raw ? 0x80 : 0x9e, raw ? 0x86 : 0x9a);
	apdu.cla = 0x00;
	apdu.data = input;
	apdu.datalen = apdu.lc = input_len;
	/* Both raw operations take a full RSA representative with no prefix.
	 * The extended Le is 0000; the actual response must be 256 bytes. */
	apdu.le = raw ? 65536 : sizeof(response);
	apdu.resp = response;
	apdu.resplen = sizeof(response);
	/* GET RESPONSE may collect the result, but do not retry PSO. */
	apdu.flags |= SC_APDU_FLAGS_NO_RETRY_WL;
	r = epki_transmit_security_apdu(card, &apdu);
	if (r == SC_SUCCESS) {
		if (apdu.resplen == sizeof(response)) {
			memcpy(output, response, sizeof(response));
			r = sizeof(response);
		} else {
			r = SC_ERROR_UNKNOWN_DATA_RECEIVED;
		}
	}
	sc_mem_clear(response, sizeof(response));
done:
	sc_unlock(card);
	return r;
}

static int
epki_compute_signature(sc_card_t *card, const u8 *input,
		size_t input_len, u8 *output, size_t output_len)
{
	return epki_perform_rsa(card, 1, input, input_len, output, output_len);
}

static int
epki_decipher(sc_card_t *card, const u8 *input, size_t input_len,
		u8 *output, size_t output_len)
{
	return epki_perform_rsa(card, 0, input, input_len, output, output_len);
}

static struct sc_card_operations epki_ops;
static struct sc_card_driver epki_driver = {
		"SmartCafe Expert 7 (ePKIApplet 2.130)", "epki",
		&epki_ops, NULL, 0, NULL};

struct sc_card_driver *
sc_get_epki_driver(void)
{
	const struct sc_card_operations *iso = sc_get_iso7816_driver()->ops;

	/* Allowlist operations: never inherit ISO write or security operations. */
	memset(&epki_ops, 0, sizeof(epki_ops));
	epki_ops.match_card = epki_match_card;
	epki_ops.init = epki_init;
	epki_ops.finish = epki_finish;
	epki_ops.card_reader_lock_obtained = epki_reader_lock_obtained;
	epki_ops.read_binary = epki_read_binary;
	epki_ops.read_record = epki_read_record;
	epki_ops.select_file = epki_select_file;
	epki_ops.get_response = iso->get_response;
	epki_ops.check_sw = iso->check_sw;
	epki_ops.process_fci = iso->process_fci;
	epki_ops.pin_cmd = epki_pin_cmd;
	epki_ops.logout = epki_logout;
	epki_ops.compute_signature = epki_compute_signature;
	epki_ops.decipher = epki_decipher;
	epki_ops.set_security_env = epki_set_security_env;
	return &epki_driver;
}
