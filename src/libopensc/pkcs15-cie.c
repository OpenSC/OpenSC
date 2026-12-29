/*
 * pkcs15-cie.c: PKCS#15 emulation for Italian Electronic Identity Card (CIE 3.0)
 *
 * Copyright (C) 2026 OpenSC Project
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

#include <stdlib.h>
#include <string.h>

#include "opensc.h"
#include "cards.h"
#include "common/compat_strlcpy.h"
#include "iasecc-cie.h"
#include "internal.h"
#include "pkcs15.h"

static const struct sc_pkcs15_id cie_auth_id = { { CIE_AUTH_ID }, 1 };
static const struct sc_pkcs15_id cie_puk_id = { { CIE_PUK_ID }, 1 };
static const struct sc_pkcs15_id cie_cert_id = { { CIE_CERT_ID }, 1 };

static int cie_add_certificate(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_cert_info info;
	struct sc_pkcs15_object obj;

	memset(&info, 0, sizeof(info));
	memset(&obj, 0, sizeof(obj));

	info.id = cie_cert_id;
	sc_format_path("3F001003", &info.path);

	obj.auth_id = cie_auth_id;
	obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;
	strlcpy(obj.label, "CIE Authentication Certificate", sizeof(obj.label));

	return sc_pkcs15emu_add_x509_cert(p15card, &obj, &info);
}

static int cie_add_private_key(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_prkey_info info;
	struct sc_pkcs15_object obj;

	memset(&info, 0, sizeof(info));
	memset(&obj, 0, sizeof(obj));

	info.id = cie_cert_id;
	info.native = 1;
	info.key_reference = CIE_SIGN_KEY_REF;
	info.modulus_length = 2048;
	info.usage = SC_PKCS15_PRKEY_USAGE_SIGN;

	obj.auth_id = cie_auth_id;
	obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;
	strlcpy(obj.label, "CIE Authentication Key", sizeof(obj.label));

	return sc_pkcs15emu_add_rsa_prkey(p15card, &obj, &info);
}

static int cie_add_puk(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_auth_info info;
	struct sc_pkcs15_object obj;

	memset(&info, 0, sizeof(info));
	memset(&obj, 0, sizeof(obj));

	info.auth_id = cie_puk_id;
	info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	info.attrs.pin.reference = CIE_PUK_REF;
	info.attrs.pin.flags = SC_PKCS15_PIN_TYPE_FLAGS_PUK_LOCAL |
			       SC_PKCS15_PIN_FLAG_CHANGE_DISABLED |
			       SC_PKCS15_PIN_FLAG_UNBLOCK_DISABLED;
	info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	info.attrs.pin.min_length = 8;
	info.attrs.pin.stored_length = 8;
	info.attrs.pin.max_length = 8;
	info.tries_left = -1;
	info.max_tries = 10;
	sc_format_path("3F00", &info.path);

	strlcpy(obj.label, "CIE PUK", sizeof(obj.label));

	return sc_pkcs15emu_add_pin_obj(p15card, &obj, &info);
}

static int cie_add_pin(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_auth_info info;
	struct sc_pkcs15_object obj;

	memset(&info, 0, sizeof(info));
	memset(&obj, 0, sizeof(obj));

	info.auth_id = cie_auth_id;
	info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	info.attrs.pin.reference = CIE_PIN_REF;
	info.attrs.pin.flags = SC_PKCS15_PIN_TYPE_FLAGS_PIN_LOCAL;
	info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	info.attrs.pin.min_length = 8;
	info.attrs.pin.stored_length = 8;
	info.attrs.pin.max_length = 8;
	info.tries_left = -1;
	info.max_tries = 3;
	sc_format_path("3F00", &info.path);

	obj.flags = SC_PKCS15_CO_FLAG_MODIFIABLE;
	obj.auth_id = cie_puk_id;
	strlcpy(obj.label, "CIE PIN", sizeof(obj.label));

	return sc_pkcs15emu_add_pin_obj(p15card, &obj, &info);
}

int sc_pkcs15emu_cie_init_ex(sc_pkcs15_card_t *p15card, struct sc_aid *aid)
{
	sc_card_t *card = p15card->card;
	char serial[13] = { 0 };
	int r;

	(void)aid;
	LOG_FUNC_CALLED(card->ctx);
	if (card->type != SC_CARD_TYPE_IASECC_CIE)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_WRONG_CARD);

	p15card->opts.use_pin_cache = 0;
	p15card->opts.use_file_cache = SC_PKCS15_OPTS_CACHE_NO_FILES;

	set_string(&p15card->tokeninfo->label, "CIE 3.0");
	set_string(&p15card->tokeninfo->manufacturer_id, "IPZS / Ministero dell'Interno");
	p15card->tokeninfo->flags = SC_PKCS15_TOKEN_READONLY;

	if (card->serialnr.len >= 12) {
		memcpy(serial, card->serialnr.value, 12);
		set_string(&p15card->tokeninfo->serial_number, serial);
	} else {
		set_string(&p15card->tokeninfo->serial_number, "000000000000");
	}

	r = cie_add_certificate(p15card);
	LOG_TEST_RET(card->ctx, r, "add CIE certificate failed");

	r = cie_add_private_key(p15card);
	LOG_TEST_RET(card->ctx, r, "add CIE private key failed");

	r = cie_add_puk(p15card);
	LOG_TEST_RET(card->ctx, r, "add CIE PUK failed");

	r = cie_add_pin(p15card);
	LOG_TEST_RET(card->ctx, r, "add CIE PIN failed");

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}
