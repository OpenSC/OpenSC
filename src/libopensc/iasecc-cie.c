/*
 * iasecc-cie.c: Support for Italian Electronic Identity Card (CIE 3.0)
 *               as an IAS-ECC sub-driver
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

#if defined(ENABLE_OPENSSL) && defined(ENABLE_SM)
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#endif

#include "asn1.h"
#include "cards.h"
#include "iasecc-cie.h"
#include "iasecc-sdo.h"
#include "internal.h"
#include "opensc.h"
#include "pkcs15.h"
#include "sm/sm-iso.h"

#if defined(ENABLE_OPENSSL) && defined(ENABLE_SM)

#define CIE_SM_SEND_SIZE    0xE7
#define CIE_PLAIN_SEND_SIZE 255
#define CIE_MAX_READ_SIZE   128

enum cie_chip_family {
	CIE_CHIP_UNKNOWN = 0,
	CIE_CHIP_GEMALTO,
	CIE_CHIP_NXP,
	CIE_CHIP_STM,
	CIE_CHIP_ITJ4
};

struct cie_sm_priv {
	u8 k_enc[24];
	u8 k_mac[16];
	u8 ssc[8];
	int in_transmit;
	int pin_verified;
};

struct cie_priv {
	enum cie_chip_family family;
	int reader_reset;
	u8 dh_p[256];
	u8 dh_q[32];
	u8 dh_g[256];
	u8 dh_y_ifd[256];
	u8 dh_y_icc[256];
	u8 ca_mod[256];
	u8 ca_car[8];
	u8 ca_aid[6];
	u8 dapp_mod[256];
	u8 dapp_exp[8];
	size_t dapp_exp_len;
	sc_security_env_t sec_env;
	int sec_env_valid;
};

#define CIE_DATA(card) ((struct cie_priv *)((card)->drv_data))

static const u8 cie_ias_root_aid[] = {
		0xA0, 0x00, 0x00, 0x00, 0x30, 0x80, 0x00, 0x00, 0x00, 0x09, 0x81, 0x60, 0x01};

static const u8 cie_df_aid[] = {
		0xA0, 0x00, 0x00, 0x00, 0x00, 0x39};

/*
 * Publicly documented terminal key pair (PuK.CV / PrK.CV) used for External
 * Authentication when establishing Secure Messaging with the CIE 3.0 chip.
 * - Protocol specification (section "External Authentication", p. 17):
 *   https://www.cartaidentita.interno.gov.it/downloads/2021/03/cie_3.0_-_specifiche_chip.pdf
 * - Key values published in the official Italian CIE middleware (BSD-3-Clause):
 *   https://github.com/italia/cie-middleware
 */
static const u8 cie_extauth_privexp[256] = {
		0x18, 0x6B, 0x31, 0x48, 0x8C, 0x25, 0xDC, 0xF8, 0x5D, 0x95, 0x3D, 0x36, 0x30, 0xC0, 0xD0, 0x73,
		0xBA, 0x1C, 0x6A, 0xA2, 0x45, 0x81, 0xAD, 0x25, 0x4F, 0x3B, 0x67, 0x19, 0xC5, 0xD7, 0x2C, 0xCA,
		0x3E, 0x5C, 0xDC, 0x5A, 0x1E, 0x53, 0x16, 0x57, 0x8D, 0x75, 0x95, 0x4F, 0xF7, 0x3B, 0x23, 0x7B,
		0x53, 0x2C, 0x9F, 0x8D, 0xE4, 0xA2, 0xC4, 0xC9, 0x11, 0x38, 0x5A, 0x23, 0xE6, 0x3E, 0x33, 0xE4,
		0x7E, 0xE4, 0x5E, 0x66, 0xEF, 0xD4, 0x9B, 0x18, 0xE0, 0x2C, 0xFF, 0x87, 0x59, 0x8C, 0x39, 0x10,
		0x9E, 0x8F, 0x86, 0xA6, 0x6B, 0xC3, 0x30, 0x24, 0x9C, 0xE3, 0xFC, 0xAD, 0x65, 0x5D, 0xCD, 0xBF,
		0x98, 0xC9, 0xC5, 0xE4, 0x79, 0x32, 0x1A, 0xF5, 0x3B, 0x51, 0x7D, 0x04, 0x10, 0x61, 0x88, 0x0A,
		0x64, 0x7B, 0xBE, 0x0F, 0xF8, 0x13, 0x68, 0x34, 0x70, 0xE6, 0xC5, 0x00, 0x94, 0xCE, 0x81, 0xD0,
		0x64, 0xE2, 0x04, 0xE3, 0x51, 0xBD, 0x3A, 0xE0, 0xA7, 0x94, 0x7D, 0x8E, 0x91, 0xC3, 0xFD, 0x5C,
		0x0A, 0x15, 0x23, 0x3C, 0x34, 0x9A, 0x52, 0x15, 0xA4, 0xE6, 0x6E, 0x21, 0xC5, 0xD3, 0x34, 0x98,
		0xE7, 0x19, 0x91, 0xEA, 0x24, 0x47, 0x3B, 0x29, 0xF1, 0x47, 0x5F, 0x6F, 0xD9, 0xBE, 0x39, 0x96,
		0xE1, 0x9B, 0xD4, 0x74, 0xFA, 0xD1, 0xB4, 0x1E, 0xA0, 0xDC, 0xD2, 0xFC, 0x16, 0xC9, 0xBF, 0xFA,
		0x07, 0x1B, 0xFE, 0xC1, 0xB2, 0x24, 0x15, 0x18, 0x48, 0x11, 0xC1, 0x98, 0x5F, 0xBF, 0xE3, 0xE7,
		0xB4, 0xF4, 0x4A, 0x4B, 0x3C, 0x8D, 0xFA, 0xB4, 0xD9, 0x0C, 0xEC, 0xFC, 0x5E, 0x60, 0x8D, 0x67,
		0x3E, 0x67, 0x62, 0xC6, 0x2C, 0xB7, 0x98, 0x34, 0x12, 0x71, 0x14, 0x9B, 0xA6, 0x88, 0x16, 0x2E,
		0xC7, 0xD0, 0xE3, 0x46, 0x8F, 0x65, 0xA9, 0x4A, 0xB4, 0xAD, 0x1A, 0xB6, 0x7E, 0x37, 0xBF, 0xC1};

static const u8 cie_ts_module[256] = {
		0xba, 0x28, 0x37, 0xab, 0x4c, 0x6b, 0xb8, 0x27, 0x57, 0x7b, 0xff, 0x4e, 0xb7, 0xb1, 0xe4, 0x9c,
		0xdd, 0xe0, 0xf1, 0x66, 0x14, 0xd1, 0xef, 0x24, 0xc1, 0xb7, 0x5c, 0xf7, 0x0f, 0xb1, 0x2c, 0xd1,
		0x8f, 0x4d, 0x14, 0xe2, 0x81, 0x4b, 0xa4, 0x87, 0x7e, 0xa8, 0x00, 0xe1, 0x75, 0x90, 0x60, 0x76,
		0xb5, 0x62, 0xba, 0x53, 0x59, 0x73, 0xc5, 0xd8, 0xb3, 0x78, 0x05, 0x1d, 0x8a, 0xfc, 0x74, 0x07,
		0xa1, 0xd9, 0x19, 0x52, 0x9e, 0x03, 0xc1, 0x06, 0xcd, 0xa1, 0x8d, 0x69, 0x9a, 0xfb, 0x0d, 0x8a,
		0xb4, 0xfd, 0xdd, 0x9d, 0xc7, 0x19, 0x15, 0x9a, 0x50, 0xde, 0x94, 0x68, 0xf0, 0x2a, 0xb1, 0x03,
		0xe2, 0x82, 0xa5, 0x0e, 0x71, 0x6e, 0xc2, 0x3c, 0xda, 0x5b, 0xfc, 0x4a, 0x23, 0x2b, 0x09, 0xa4,
		0xb2, 0xc7, 0x07, 0x45, 0x93, 0x95, 0x49, 0x09, 0x9b, 0x44, 0x83, 0xcb, 0xae, 0x62, 0xd0, 0x09,
		0x96, 0x74, 0xdb, 0xf6, 0xf3, 0x9b, 0x72, 0x23, 0xa9, 0x9d, 0x88, 0xe3, 0x3f, 0x1a, 0x0c, 0xde,
		0xde, 0xeb, 0xbd, 0xc3, 0x55, 0x17, 0xab, 0xe9, 0x88, 0x0a, 0xab, 0x24, 0x0e, 0x1e, 0xa1, 0x66,
		0x28, 0x3a, 0x27, 0x4a, 0x9a, 0xd9, 0x3b, 0x4b, 0x1d, 0x19, 0xf3, 0x67, 0x9f, 0x3e, 0x8b, 0x5f,
		0xf6, 0xa1, 0xe0, 0xed, 0x73, 0x6e, 0x84, 0xd5, 0xab, 0xe0, 0x3c, 0x59, 0xe7, 0x34, 0x6b, 0x42,
		0x18, 0x75, 0x5d, 0x75, 0x36, 0x6c, 0xbf, 0x41, 0x36, 0xf0, 0xa2, 0x6c, 0x3d, 0xc7, 0x0a, 0x69,
		0xab, 0xaa, 0xf6, 0x6e, 0x13, 0xa1, 0xb2, 0xfa, 0xad, 0x05, 0x2c, 0xa6, 0xec, 0x9c, 0x51, 0xe2,
		0xae, 0xd1, 0x4d, 0x16, 0xe0, 0x90, 0x25, 0x4d, 0xc3, 0xf6, 0x4e, 0xa2, 0xbd, 0x8a, 0x83, 0x6b,
		0xba, 0x99, 0xde, 0xfa, 0xcb, 0xa3, 0xa6, 0x13, 0xae, 0xed, 0xd9, 0x3a, 0x96, 0x15, 0x27, 0x3d};

static const u8 cie_ts_privexp[256] = {
		0x47, 0x16, 0xc2, 0xa3, 0x8c, 0xcc, 0x7a, 0x07, 0xb4, 0x15, 0xeb, 0x1a, 0x61, 0x75, 0xf2, 0xaa,
		0xa0, 0xe4, 0x9c, 0xea, 0xf1, 0xba, 0x75, 0xcb, 0xa0, 0x9a, 0x68, 0x4b, 0x04, 0xd8, 0x11, 0x18,
		0x79, 0xd3, 0xe2, 0xcc, 0xd8, 0xb9, 0x4d, 0x3c, 0x5c, 0xf6, 0xc5, 0x57, 0x53, 0xf0, 0xed, 0x95,
		0x87, 0x91, 0x0b, 0x3c, 0x77, 0x25, 0x8a, 0x01, 0x46, 0x0f, 0xe8, 0x4c, 0x2e, 0xde, 0x57, 0x64,
		0xee, 0xbe, 0x9c, 0x37, 0xfb, 0x95, 0xcd, 0x69, 0xce, 0xaf, 0x09, 0xf4, 0xb1, 0x35, 0x7c, 0x27,
		0x63, 0x14, 0xab, 0x43, 0xec, 0x5b, 0x3c, 0xef, 0xb0, 0x40, 0x3f, 0x86, 0x8f, 0x68, 0x8e, 0x2e,
		0xc0, 0x9a, 0x49, 0x73, 0xe9, 0x87, 0x75, 0x6f, 0x8d, 0xa7, 0xa1, 0x01, 0xa2, 0xca, 0x75, 0xa5,
		0x4a, 0x8c, 0x4c, 0xcf, 0x9a, 0x1b, 0x61, 0x47, 0xe4, 0xde, 0x56, 0x42, 0x3a, 0xf7, 0x0b, 0x20,
		0x67, 0x17, 0x9c, 0x5e, 0xeb, 0x64, 0x68, 0x67, 0x86, 0x34, 0x78, 0xd7, 0x52, 0xc7, 0xf4, 0x12,
		0xdb, 0x27, 0x75, 0x41, 0x57, 0x5a, 0xa0, 0x61, 0x9d, 0x30, 0xbc, 0xcc, 0x8d, 0x87, 0xe6, 0x17,
		0x0b, 0x33, 0x43, 0x9a, 0x2c, 0x93, 0xf2, 0xd9, 0x7e, 0x18, 0xc0, 0xa8, 0x23, 0x43, 0xa6, 0x01,
		0x2a, 0x5b, 0xb1, 0x82, 0x28, 0x08, 0xf0, 0x1b, 0x5c, 0xfd, 0x85, 0x67, 0x3a, 0xc0, 0x96, 0x4c,
		0x5f, 0x3c, 0xfd, 0x2d, 0xaf, 0x81, 0x42, 0x35, 0x97, 0x64, 0xa9, 0xad, 0xb9, 0xe3, 0xf7, 0x6d,
		0xb6, 0x13, 0x46, 0x1c, 0x1b, 0xc9, 0x13, 0xdc, 0x9a, 0xc0, 0xab, 0x50, 0xd3, 0x65, 0xf7, 0x7c,
		0xb9, 0x31, 0x94, 0xc9, 0x8a, 0xa9, 0x66, 0xd8, 0x9c, 0xdd, 0x55, 0x51, 0x25, 0xa5, 0xe5, 0x9e,
		0xcf, 0x4f, 0xa3, 0xf0, 0xc3, 0xfd, 0x61, 0x0c, 0xd3, 0xd0, 0x56, 0x43, 0x93, 0x38, 0xfd, 0x81};

static const u8 cie_ts_pubexp[4] = {0x00, 0x01, 0x00, 0x01};

static void
cie_inc_ssc(u8 ssc[8])
{
	int i;
	for (i = 7; i >= 0 && ++ssc[i] == 0; i--)
		;
}

static int
cie_retail_mac(sc_context_t *ctx, const u8 k_mac[16], const u8 ssc[8],
		const u8 *data, size_t datalen, u8 mac[8])
{
	EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
	EVP_CIPHER *ecb3 = sc_evp_cipher(ctx, "DES-EDE3-ECB");
	u8 k1[24], k2[24], iv[8], block[8];
	size_t offset = 0;
	int outl = 0, r = SC_ERROR_INTERNAL;

	if (!cctx || !ecb3) {
		sc_evp_cipher_free(ecb3);
		EVP_CIPHER_CTX_free(cctx);
		return SC_ERROR_OUT_OF_MEMORY;
	}

	memcpy(k1, k_mac, 8);
	memcpy(k1 + 8, k_mac, 8);
	memcpy(k1 + 16, k_mac, 8);
	memcpy(k2, k_mac + 8, 8);
	memcpy(k2 + 8, k_mac + 8, 8);
	memcpy(k2 + 16, k_mac + 8, 8);

	if (EVP_EncryptInit_ex(cctx, ecb3, NULL, k1, NULL) != 1)
		goto err;
	EVP_CIPHER_CTX_set_padding(cctx, 0);
	if (EVP_EncryptUpdate(cctx, iv, &outl, ssc, 8) != 1)
		goto err;

	while (offset < datalen) {
		size_t i;
		for (i = 0; i < 8; i++)
			block[i] = iv[i] ^ ((offset + i < datalen) ? data[offset + i] : 0x00);
		if (EVP_EncryptUpdate(cctx, iv, &outl, block, 8) != 1)
			goto err;
		offset += 8;
	}

	EVP_CIPHER_CTX_reset(cctx);
	if (EVP_DecryptInit_ex(cctx, ecb3, NULL, k2, NULL) != 1)
		goto err;
	EVP_CIPHER_CTX_set_padding(cctx, 0);
	if (EVP_DecryptUpdate(cctx, block, &outl, iv, 8) != 1)
		goto err;

	EVP_CIPHER_CTX_reset(cctx);
	if (EVP_EncryptInit_ex(cctx, ecb3, NULL, k1, NULL) != 1)
		goto err;
	EVP_CIPHER_CTX_set_padding(cctx, 0);
	if (EVP_EncryptUpdate(cctx, mac, &outl, block, 8) != 1)
		goto err;

	r = SC_SUCCESS;
err:
	sc_mem_clear(k1, sizeof(k1));
	sc_mem_clear(k2, sizeof(k2));
	sc_evp_cipher_free(ecb3);
	EVP_CIPHER_CTX_free(cctx);
	return r;
}

static int
cie_sm_crypt(sc_card_t *card, const struct iso_sm_ctx *ctx,
		const u8 *in, size_t len, u8 **out, int enc)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
	EVP_CIPHER *cbc3 = sc_evp_cipher(card->ctx, "DES-EDE3-CBC");
	u8 iv[8] = {0};
	u8 *buf = malloc(len + 8);
	int outl = 0, r = SC_ERROR_INTERNAL;

	if (!cctx || !cbc3 || !buf) {
		r = SC_ERROR_OUT_OF_MEMORY;
		goto err;
	}
	if (EVP_CipherInit_ex(cctx, cbc3, NULL, priv->k_enc, iv, enc) == 1 &&
			EVP_CIPHER_CTX_set_padding(cctx, 0) == 1 &&
			EVP_CipherUpdate(cctx, buf, &outl, in, (int)len) == 1) {
		*out = buf;
		buf = NULL;
		r = outl;
	}
err:
	free(buf);
	sc_evp_cipher_free(cbc3);
	EVP_CIPHER_CTX_free(cctx);
	return r;
}

static int
cie_sm_encrypt(sc_card_t *card, const struct iso_sm_ctx *ctx,
		const u8 *data, size_t datalen, u8 **enc)
{
	return cie_sm_crypt(card, ctx, data, datalen, enc, 1);
}

static int
cie_sm_decrypt(sc_card_t *card, const struct iso_sm_ctx *ctx,
		const u8 *enc, size_t enclen, u8 **data)
{
	return cie_sm_crypt(card, ctx, enc, enclen, data, 0);
}

static int
cie_sm_authenticate(sc_card_t *card, const struct iso_sm_ctx *ctx,
		const u8 *data, size_t datalen, u8 **outdata)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	u8 *mac = malloc(8);
	int r;

	if (!mac)
		return SC_ERROR_OUT_OF_MEMORY;
	r = cie_retail_mac(card->ctx, priv->k_mac, priv->ssc, data, datalen, mac);
	if (r != SC_SUCCESS) {
		free(mac);
		return r;
	}
	*outdata = mac;
	return 8;
}

static int
cie_sm_verify_auth(sc_card_t *card, const struct iso_sm_ctx *ctx,
		const u8 *mac, size_t maclen,
		const u8 *macdata, size_t macdatalen)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	u8 expected[8];
	int r = cie_retail_mac(card->ctx, priv->k_mac, priv->ssc, macdata, macdatalen, expected);

	if (r != SC_SUCCESS)
		return r;
	return (maclen == 8 && CRYPTO_memcmp(mac, expected, 8) == 0)
			       ? SC_SUCCESS
			       : SC_ERROR_SM_AUTHENTICATION_FAILED;
}

static int
cie_sm_pre_transmit(sc_card_t *card, const struct iso_sm_ctx *ctx, sc_apdu_t *apdu)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	(void)card;
	(void)apdu;
	cie_inc_ssc(priv->ssc);
	priv->in_transmit = 1;
	return SC_SUCCESS;
}

static int
cie_sm_post_transmit(sc_card_t *card, const struct iso_sm_ctx *ctx, sc_apdu_t *sm_apdu)
{
	struct cie_sm_priv *priv = ctx->priv_data;
	(void)card;
	(void)sm_apdu;
	cie_inc_ssc(priv->ssc);
	priv->in_transmit = 0;
	return SC_SUCCESS;
}

static void
cie_sm_clear_free(const struct iso_sm_ctx *ctx)
{
	if (ctx && ctx->priv_data) {
		sc_mem_clear(ctx->priv_data, sizeof(struct cie_sm_priv));
		free(ctx->priv_data);
	}
}

/* SW 6100 in Secure Messaging requires CLA 0x0C for GET RESPONSE */
static int
cie_get_response(sc_card_t *card, size_t *count, u8 *buf)
{
	struct iso_sm_ctx *sctx = card->sm_ctx.info.cmd_data;
	struct cie_sm_priv *sm = sctx ? sctx->priv_data : NULL;
	sc_apdu_t apdu;
	int r;

	if (!sm || !sm->in_transmit || *count != 256)
		return sc_get_iso7816_driver()->ops->get_response(card, count, buf);

	sc_format_apdu(card, &apdu, SC_APDU_CASE_2, 0xC0, 0x00, 0x00);
	apdu.cla = 0x0C;
	apdu.le = 256;
	apdu.resplen = 256;
	apdu.resp = buf;
	apdu.flags |= SC_APDU_FLAGS_NO_GET_RESP;

	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "GET RESPONSE (CLA 0C) failed");
	*count = apdu.resplen;
	if (apdu.sw1 == 0x61)
		return apdu.sw2 == 0 ? 256 : apdu.sw2;
	if (apdu.sw1 == 0x90 || (apdu.sw1 == 0x62 && apdu.sw2 == 0x82))
		return 0;
	return sc_check_sw(card, apdu.sw1, apdu.sw2);
}

static enum cie_chip_family
cie_detect_family(const sc_card_t *card, int *strict_aid)
{
	static const struct {
		const u8 *pat;
		size_t len;
		int strict;
		enum cie_chip_family fam;
	} patterns[] = {
			{(const u8 *)"\x80\x31\x80\x65\x49\x54\x4E\x58\x50",		     9,	0, CIE_CHIP_NXP    },
			{(const u8 *)"\x80\x73\xC0\x21\xC0",				     5,	1, CIE_CHIP_NXP    },
			{(const u8 *)"\x80\x01\x80\x31\x80\x65\xB0\x85\x04\x00\x11",	     11, 0, CIE_CHIP_GEMALTO},
			{(const u8 *)"\x80\x01\x80\x31\x80\x65\xB0\x85\x03\x00\xEF",	     11, 0, CIE_CHIP_GEMALTO},
			{(const u8 *)"\x80\x01\x80\x66\x47\x50\x00\xB8\x00\x94\x82\x90\x00\xC5", 14, 0, CIE_CHIP_STM    },
			{(const u8 *)"\x80\x66\x47\x50\x00\xB8\x00\x7F",			 8,  0, CIE_CHIP_STM	   },
			{(const u8 *)"\x3B\x80\x80\x01\x01",				     5,	1, CIE_CHIP_STM    },
			{(const u8 *)"\x80\x31\x80\x65\x49\x54\x4A\x34",			 8,  0, CIE_CHIP_ITJ4   }
	     };
	size_t i, j;

	if (strict_aid)
		*strict_aid = 0;

	for (i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
		size_t plen = patterns[i].len;
		if (card->atr.len < plen)
			continue;
		for (j = 0; j + plen <= card->atr.len; j++) {
			if (memcmp(card->atr.value + j, patterns[i].pat, plen) == 0) {
				if (strict_aid)
					*strict_aid = patterns[i].strict;
				return patterns[i].fam;
			}
		}
	}
	return CIE_CHIP_UNKNOWN;
}

static int
cie_select_df(sc_card_t *card, enum cie_chip_family family, int strict_aid)
{
	sc_apdu_t apdu;
	int ias_first = (family == CIE_CHIP_GEMALTO || family == CIE_CHIP_STM);
	int r;

	if (strict_aid) {
		sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x04, 0x0C,
				cie_ias_root_aid, sizeof(cie_ias_root_aid), NULL, 0);
		r = sc_transmit_apdu(card, &apdu);
		if (r != SC_SUCCESS || apdu.sw1 != 0x90)
			return SC_ERROR_WRONG_CARD;
	} else if (ias_first) {
		sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x04, 0x0C,
				cie_ias_root_aid, sizeof(cie_ias_root_aid), NULL, 0);
		r = sc_transmit_apdu(card, &apdu);
		if (r != SC_SUCCESS || apdu.sw1 != 0x90) {
			sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x00, 0x00, NULL, 0, NULL, 0);
			r = sc_transmit_apdu(card, &apdu);
			LOG_TEST_RET(card->ctx, r, "SELECT MF fallback failed");
		}
	} else {
		sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x00, 0x00, NULL, 0, NULL, 0);
		r = sc_transmit_apdu(card, &apdu);
		if (r != SC_SUCCESS || apdu.sw1 != 0x90) {
			sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x04, 0x0C,
					cie_ias_root_aid, sizeof(cie_ias_root_aid), NULL, 0);
			r = sc_transmit_apdu(card, &apdu);
			LOG_TEST_RET(card->ctx, r, "SELECT IAS Root fallback failed");
		}
	}

	sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x04, 0x0C,
			cie_df_aid, sizeof(cie_df_aid), NULL, 0);
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "SELECT DF_CIE failed");
	return sc_check_sw(card, apdu.sw1, apdu.sw2);
}

int
iasecc_cie_match_card(sc_card_t *card)
{
	int strict_aid = 0;
	enum cie_chip_family family = cie_detect_family(card, &strict_aid);
	sc_apdu_t apdu;
	u8 nis[16];

	if (family == CIE_CHIP_UNKNOWN)
		return 0;

	if (cie_select_df(card, family, strict_aid) != SC_SUCCESS)
		return 0;

	/* Verify EF.ID_Servizi (1001, SFI 01) readable in plain to avoid false positives */
	sc_format_apdu_ex(&apdu, 0x00, 0xB0, 0x81, 0x00, NULL, 0, nis, 12);
	if (sc_transmit_apdu(card, &apdu) != SC_SUCCESS || apdu.sw1 != 0x90 || apdu.resplen < 12)
		return 0;

	memcpy(card->serialnr.value, nis, 12);
	card->serialnr.len = 12;
	return 1;
}

static int
cie_get_data_tag(sc_card_t *card, const u8 *req, size_t reqlen,
		unsigned int tag, u8 *out, size_t expected_len)
{
	sc_apdu_t apdu;
	u8 resp[600] = {0};
	const u8 *p, *val;
	size_t plen = 0, vallen = 0;
	int r;

	sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0xCB, 0x3F, 0xFF);
	apdu.data = req;
	apdu.datalen = reqlen;
	apdu.lc = reqlen;
	apdu.resp = resp;
	apdu.resplen = sizeof(resp);
	apdu.le = 256;

	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "GET DATA failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "GET DATA SW error");

	p = resp;
	plen = apdu.resplen;
	val = sc_asn1_find_tag(card->ctx, p, plen, 0x70, &vallen);
	if (val) {
		p = val;
		plen = vallen;
	}
	val = sc_asn1_find_tag(card->ctx, p, plen, 0xBFA101, &vallen);
	if (val) {
		p = val;
		plen = vallen;
	}
	val = sc_asn1_find_tag(card->ctx, p, plen, 0xA3, &vallen);
	if (val) {
		p = val;
		plen = vallen;
	}

	val = sc_asn1_find_tag(card->ctx, p, plen, tag, &vallen);
	if (!val || vallen != expected_len)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);

	memcpy(out, val, expected_len);
	return SC_SUCCESS;
}

static int
cie_read_dh_params(sc_card_t *card, struct cie_priv *priv)
{
	u8 req_single[] = {0x4D, 0x0A, 0x70, 0x08, 0xBF, 0xA1, 0x01, 0x04, 0xA3, 0x02, 0x97, 0x00};
	int r;

	/* Gemalto supports batch GET DATA; single-tag GET DATA works across all chip families */
	req_single[10] = 0x97;
	r = cie_get_data_tag(card, req_single, sizeof(req_single), 0x97, priv->dh_g, 256);
	LOG_TEST_RET(card->ctx, r, "GET DATA DH g failed");

	req_single[10] = 0x98;
	r = cie_get_data_tag(card, req_single, sizeof(req_single), 0x98, priv->dh_p, 256);
	LOG_TEST_RET(card->ctx, r, "GET DATA DH p failed");

	req_single[10] = 0x99;
	r = cie_get_data_tag(card, req_single, sizeof(req_single), 0x99, priv->dh_q, 32);
	LOG_TEST_RET(card->ctx, r, "GET DATA DH q failed");

	return SC_SUCCESS;
}

static int
cie_read_dapp_keys(sc_card_t *card, struct cie_priv *priv)
{
	sc_apdu_t apdu;
	const u8 get_ca[] = {0x4D, 0x09, 0x70, 0x07, 0xBF, 0xA0, 0x04, 0x03, 0x7F, 0x49, 0x80};
	u8 ca_resp[400] = {0};
	u8 int_kpub[512] = {0};
	const u8 *p, *tag;
	size_t plen = 0, taglen = 0, kpub_len = 0;
	int r;

	/* 1. GET DATA ExtCV.Kpub (BF A0 04) */
	sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0xCB, 0x3F, 0xFF);
	apdu.data = get_ca;
	apdu.datalen = sizeof(get_ca);
	apdu.lc = sizeof(get_ca);
	apdu.resp = ca_resp;
	apdu.resplen = sizeof(ca_resp);
	apdu.le = 256;
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "GET DATA ExtCV.Kpub failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "ExtCV.Kpub SW error");

	/* Unwrap constructed containers 0x70 -> 0xBFA004 -> 0x7F49 */
	p = ca_resp;
	plen = apdu.resplen;
	tag = sc_asn1_find_tag(card->ctx, p, plen, 0x70, &taglen);
	if (tag) {
		p = tag;
		plen = taglen;
	}
	tag = sc_asn1_find_tag(card->ctx, p, plen, 0xBFA004, &taglen);
	if (tag) {
		p = tag;
		plen = taglen;
	}
	tag = sc_asn1_find_tag(card->ctx, p, plen, 0x7F49, &taglen);
	if (tag) {
		p = tag;
		plen = taglen;
	}

	tag = sc_asn1_find_tag(card->ctx, p, plen, 0x81, &taglen);
	if (!tag || taglen != 256)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);
	memcpy(priv->ca_mod, tag, 256);

	tag = sc_asn1_find_tag(card->ctx, p, plen, 0x5F20, &taglen);
	if (!tag || taglen < 12)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);
	memcpy(priv->ca_car, tag + 4, 8);

	tag = sc_asn1_find_tag(card->ctx, p, plen, 0x5F4C, &taglen);
	if (!tag || taglen < 6)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);
	memcpy(priv->ca_aid, tag, 6);

	/* 2. Select and read EF.Int.Kpub (1004) until EOF and parse RSAPublicKey */
	{
		sc_apdu_t sel;
		const u8 fid_1004[2] = {0x10, 0x04};
		u8 fci[64];

		sc_format_apdu_ex(&sel, 0x00, 0xA4, 0x02, 0x04, fid_1004, 2, fci, sizeof(fci));
		sel.le = 0;
		r = sc_transmit_apdu(card, &sel);
		LOG_TEST_RET(card->ctx, r, "SELECT 1004 failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, sel.sw1, sel.sw2), "SELECT 1004 SW");

		r = sc_read_binary(card, 0, int_kpub, sizeof(int_kpub), 0);
		if (r <= 0)
			LOG_FUNC_RETURN(card->ctx, r < 0 ? r : SC_ERROR_INVALID_DATA);
		kpub_len = (size_t)r;
	}

	{
		unsigned int cla = 0, t = 0;
		size_t seq_len = 0, mlen = 0, elen = 0;
		const u8 *seq = int_kpub, *mod_p, *exp_p;

		r = sc_asn1_read_tag(&seq, kpub_len, &cla, &t, &seq_len);
		if (r != SC_SUCCESS || !seq || t != 0x10)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);

		mod_p = seq;
		r = sc_asn1_read_tag(&mod_p, seq_len, &cla, &t, &mlen);
		if (r != SC_SUCCESS || !mod_p || t != 0x02)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);

		exp_p = mod_p + mlen;
		if (mlen == 257 && mod_p[0] == 0x00) {
			mod_p++;
			mlen--;
		}
		if (mlen != 256)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);
		memcpy(priv->dapp_mod, mod_p, 256);

		r = sc_asn1_read_tag(&exp_p, (size_t)((seq + seq_len) - exp_p), &cla, &t, &elen);
		if (r != SC_SUCCESS || !exp_p || t != 0x02 || elen == 0 || elen > 8)
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_DATA);
		memcpy(priv->dapp_exp, exp_p, elen);
		priv->dapp_exp_len = elen;
	}
	return SC_SUCCESS;
}

static int
cie_establish_dh_sm(sc_card_t *card, struct cie_priv *priv)
{
	u8 zz_buf[256] = {0};
	BIGNUM *p = NULL, *q = NULL, *g = NULL, *x = NULL, *y = NULL, *bn_icc = NULL, *zz = NULL;
	BN_CTX *bn_ctx = NULL;
	sc_apdu_t apdu;
	u8 mse_data[266], y_resp[300] = {0};
	const u8 get_y[] = {0x4D, 0x04, 0xA6, 0x02, 0x91, 0x00};
	struct cie_sm_priv *sm_priv = NULL;
	struct iso_sm_ctx *sctx = NULL;
	u8 kdf_in[260] = {0}, digest[SHA256_DIGEST_LENGTH] = {0};
	int r = SC_ERROR_INTERNAL;

	bn_ctx = BN_CTX_new();
	p = BN_bin2bn(priv->dh_p, 256, NULL);
	q = BN_bin2bn(priv->dh_q, 32, NULL);
	g = BN_bin2bn(priv->dh_g, 256, NULL);
	x = BN_new();
	y = BN_new();
	zz = BN_new();
	if (!bn_ctx || !p || !q || !g || !x || !y || !zz) {
		r = SC_ERROR_OUT_OF_MEMORY;
		goto done;
	}

	if (BN_cmp(q, BN_value_one()) <= 0) {
		r = SC_ERROR_INVALID_DATA;
		goto done;
	}

	do {
		if (BN_rand_range(x, q) != 1) {
			r = SC_ERROR_SM_RAND_FAILED;
			goto done;
		}
	} while (!BN_is_odd(x));

	BN_set_flags(x, BN_FLG_CONSTTIME);
	if (BN_mod_exp(y, g, x, p, bn_ctx) != 1 ||
			BN_bn2binpad(y, priv->dh_y_ifd, 256) < 0) {
		goto done;
	}

	mse_data[0] = 0x80;
	mse_data[1] = 0x01;
	mse_data[2] = 0x9B;
	mse_data[3] = 0x83;
	mse_data[4] = 0x01;
	mse_data[5] = 0x81;
	mse_data[6] = 0x91;
	mse_data[7] = 0x82;
	mse_data[8] = 0x01;
	mse_data[9] = 0x00;
	memcpy(mse_data + 10, priv->dh_y_ifd, 256);

	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0x41, 0xA6);
	apdu.data = mse_data;
	apdu.datalen = sizeof(mse_data);
	apdu.lc = sizeof(mse_data);
	apdu.flags |= SC_APDU_FLAGS_CHAINING;
	r = sc_transmit_apdu(card, &apdu);
	if (r != SC_SUCCESS || apdu.sw1 != 0x90) {
		r = SC_ERROR_CARD_CMD_FAILED;
		goto done;
	}

	sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0xCB, 0x3F, 0xFF);
	apdu.data = get_y;
	apdu.datalen = sizeof(get_y);
	apdu.lc = sizeof(get_y);
	apdu.resp = y_resp;
	apdu.resplen = sizeof(y_resp);
	apdu.le = 256;
	r = sc_transmit_apdu(card, &apdu);
	if (r != SC_SUCCESS || apdu.sw1 != 0x90 || apdu.resplen < 264) {
		r = SC_ERROR_CARD_CMD_FAILED;
		goto done;
	}
	memcpy(priv->dh_y_icc, y_resp + 8, 256);

	bn_icc = BN_bin2bn(priv->dh_y_icc, 256, NULL);
	if (!bn_icc || BN_cmp(bn_icc, BN_value_one()) <= 0 || BN_cmp(bn_icc, p) >= 0) {
		r = SC_ERROR_INVALID_DATA;
		goto done;
	}
	if (BN_mod_exp(zz, bn_icc, x, p, bn_ctx) != 1) {
		goto done;
	}
	if (BN_is_zero(zz) || BN_is_one(zz)) {
		r = SC_ERROR_INVALID_DATA;
		goto done;
	}
	if (BN_bn2binpad(zz, zz_buf, 256) < 0) {
		goto done;
	}
	sm_priv = calloc(1, sizeof(*sm_priv));
	sctx = iso_sm_ctx_create();
	if (!sm_priv || !sctx) {
		free(sm_priv);
		iso_sm_ctx_clear_free(sctx);
		r = SC_ERROR_OUT_OF_MEMORY;
		goto done;
	}

	memcpy(kdf_in, zz_buf, 256);
	kdf_in[256] = 0x00;
	kdf_in[257] = 0x00;
	kdf_in[258] = 0x00;
	kdf_in[259] = 0x01;
	if (EVP_Digest(kdf_in, 260, digest, NULL, EVP_sha256(), NULL) != 1) {
		free(sm_priv);
		iso_sm_ctx_clear_free(sctx);
		goto done;
	}
	memcpy(sm_priv->k_enc, digest, 16);
	memcpy(sm_priv->k_enc + 16, sm_priv->k_enc, 8);

	kdf_in[259] = 0x02;
	if (EVP_Digest(kdf_in, 260, digest, NULL, EVP_sha256(), NULL) != 1) {
		free(sm_priv);
		iso_sm_ctx_clear_free(sctx);
		goto done;
	}
	memcpy(sm_priv->k_mac, digest, 16);

	sm_priv->ssc[7] = 1;

	sctx->priv_data = sm_priv;
	sctx->padding_indicator = SM_ISO_PADDING;
	sctx->block_length = 8;
	sctx->encrypt = cie_sm_encrypt;
	sctx->decrypt = cie_sm_decrypt;
	sctx->authenticate = cie_sm_authenticate;
	sctx->verify_authentication = cie_sm_verify_auth;
	sctx->pre_transmit = cie_sm_pre_transmit;
	sctx->post_transmit = cie_sm_post_transmit;
	sctx->clear_free = cie_sm_clear_free;

	r = iso_sm_start(card, sctx);
	if (r != SC_SUCCESS) {
		iso_sm_ctx_clear_free(sctx);
		goto done;
	}
	card->max_send_size = CIE_SM_SEND_SIZE;

done:
	sc_mem_clear(zz_buf, sizeof(zz_buf));
	sc_mem_clear(kdf_in, sizeof(kdf_in));
	sc_mem_clear(digest, sizeof(digest));
	BN_clear_free(p);
	BN_clear_free(q);
	BN_clear_free(g);
	BN_clear_free(x);
	BN_clear_free(y);
	BN_clear_free(bn_icc);
	BN_clear_free(zz);
	BN_CTX_free(bn_ctx);
	return r;
}

static int
cie_rsa_raw(const u8 *mod, size_t mod_len, const u8 *exp, size_t exp_len,
		const u8 *in, size_t in_len, u8 *out, size_t out_len, int allow_complement)
{
	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *n = BN_bin2bn(mod, (int)mod_len, NULL);
	BIGNUM *e = BN_bin2bn(exp, (int)exp_len, NULL);
	BIGNUM *m = BN_bin2bn(in, (int)in_len, NULL);
	BIGNUM *res = BN_new();
	int r = SC_ERROR_INTERNAL;
	if (ctx && n && e && m && res &&
			BN_mod_exp(res, m, e, n, ctx) == 1 &&
			BN_bn2binpad(res, out, (int)out_len) >= 0) {
		/* ISO/IEC 9796-2 allows returning n - s instead of s */
		if (allow_complement && (out[0] != 0x6A || out[out_len - 1] != 0xBC)) {
			if (BN_sub(res, n, res) != 1 || BN_is_negative(res) ||
					BN_bn2binpad(res, out, (int)out_len) < 0) {
				goto out_free;
			}
		}
		r = SC_SUCCESS;
	}

out_free:
	BN_clear_free(n);
	BN_clear_free(e);
	BN_clear_free(m);
	BN_clear_free(res);
	BN_CTX_free(ctx);
	return r;
}

static int
cie_mutual_auth(sc_card_t *card, struct cie_priv *priv)
{
	sc_apdu_t apdu;
	const u8 sn_ifd[8] = {0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
	const u8 chr[12] = {0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
	const u8 oid[9] = {0x2A, 0x81, 0x22, 0xF4, 0x2A, 0x02, 0x04, 0x01, 0x04};
	u8 end_cert[320], to_sign[256], cert_sign[256], cert_tlv[360];
	u8 rnd_icc[8], rnd_ifd[8], prnd[222], digest[32], sign_resp[256], ch_resp[264];
	u8 int_resp[280] = {0}, int_plain[256], calc_hash[32], dummy[256];
	size_t end_len = 0, cert_tlv_len = 0, rem_len, body_len;
	struct iso_sm_ctx *sctx = card->sm_ctx.info.cmd_data;
	struct cie_sm_priv *sm = sctx ? sctx->priv_data : NULL;
	EVP_MD_CTX *mdctx = NULL;
	int r = SC_ERROR_SM_AUTHENTICATION_FAILED;

	/* 1. Build & sign Cert.TS */
	end_cert[end_len++] = 0x8A;
	memcpy(end_cert + end_len, priv->ca_car, 8);
	end_len += 8;
	memcpy(end_cert + end_len, chr, 12);
	end_len += 12;
	memcpy(end_cert + end_len, priv->ca_aid, 6);
	end_len += 6;
	end_cert[end_len++] = 0x01;
	memcpy(end_cert + end_len, oid, 9);
	end_len += 9;
	memcpy(end_cert + end_len, cie_ts_module, 256);
	end_len += 256;
	memcpy(end_cert + end_len, cie_ts_pubexp, 4);
	end_len += 4;

	if (EVP_Digest(end_cert, end_len, digest, NULL, EVP_sha256(), NULL) != 1)
		goto out;
	to_sign[0] = 0x6A;
	memcpy(to_sign + 1, end_cert, 222);
	memcpy(to_sign + 223, digest, 32);
	to_sign[255] = 0xBC;

	if (cie_rsa_raw(priv->ca_mod, 256, cie_extauth_privexp, 256,
			    to_sign, 256, cert_sign, 256, 0) != SC_SUCCESS)
		goto out;

	rem_len = end_len - 222;
	body_len = 5 + 256 + 3 + rem_len + 2 + 8;
	cert_tlv[cert_tlv_len++] = 0x7F;
	cert_tlv[cert_tlv_len++] = 0x21;
	cert_tlv[cert_tlv_len++] = 0x82;
	cert_tlv[cert_tlv_len++] = (body_len >> 8) & 0xFF;
	cert_tlv[cert_tlv_len++] = body_len & 0xFF;

	cert_tlv[cert_tlv_len++] = 0x5F;
	cert_tlv[cert_tlv_len++] = 0x37;
	cert_tlv[cert_tlv_len++] = 0x82;
	cert_tlv[cert_tlv_len++] = 0x01;
	cert_tlv[cert_tlv_len++] = 0x00;
	memcpy(cert_tlv + cert_tlv_len,
			cert_sign, 256);
	cert_tlv_len += 256;

	cert_tlv[cert_tlv_len++] = 0x5F;
	cert_tlv[cert_tlv_len++] = 0x38;
	cert_tlv[cert_tlv_len++] = (u8)rem_len;
	memcpy(cert_tlv + cert_tlv_len,
			end_cert + 222, rem_len);
	cert_tlv_len += rem_len;

	cert_tlv[cert_tlv_len++] = 0x42;
	cert_tlv[cert_tlv_len++] = 0x08;
	memcpy(cert_tlv + cert_tlv_len, priv->ca_car, 8);
	cert_tlv_len += 8;

	/* 2. MSE SET CRT DST + PSO:VERIFY CERTIFICATE */
	{
		u8 dst[] = {0x80, 0x01, 0x41, 0x83, 0x01, 0x84};
		sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0x22, 0x81, 0xB6);
		apdu.data = dst;
		apdu.datalen = sizeof(dst);
		apdu.lc = sizeof(dst);
		apdu.resp = dummy;
		apdu.resplen = sizeof(dummy);
		apdu.le = 0;
		if (sc_transmit_apdu(card, &apdu) != SC_SUCCESS || apdu.sw1 != 0x90)
			goto out;

		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x2A, 0x00, 0xAE);
		apdu.data = cert_tlv;
		apdu.datalen = cert_tlv_len;
		apdu.lc = cert_tlv_len;
		apdu.flags |= SC_APDU_FLAGS_CHAINING;
		if (sc_transmit_apdu(card, &apdu) != SC_SUCCESS || apdu.sw1 != 0x90)
			goto out;
	}

	/* 3. MSE SET AT (CHR) + GET CHALLENGE */
	{
		u8 set_chr[14] = {0x83, 0x0C};
		memcpy(set_chr + 2, chr, 12);
		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0x81, 0xA4);
		apdu.data = set_chr;
		apdu.datalen = sizeof(set_chr);
		apdu.lc = sizeof(set_chr);
		if (sc_transmit_apdu(card, &apdu) != SC_SUCCESS || apdu.sw1 != 0x90)
			goto out;

		sc_format_apdu_ex(&apdu, 0x00, 0x84, 0x00, 0x00, NULL, 0, rnd_icc, 8);
		if (sc_transmit_apdu(card, &apdu) != SC_SUCCESS || apdu.sw1 != 0x90)
			goto out;
	}

	/* 4. EXTERNAL AUTHENTICATE */
	if (RAND_bytes(prnd, sizeof(prnd)) != 1)
		goto out;
	mdctx = EVP_MD_CTX_new();
	if (!mdctx) {
		r = SC_ERROR_OUT_OF_MEMORY;
		goto out;
	}
	if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) != 1 ||
			EVP_DigestUpdate(mdctx, prnd, sizeof(prnd)) != 1 ||
			EVP_DigestUpdate(mdctx, priv->dh_y_ifd, 256) != 1 ||
			EVP_DigestUpdate(mdctx, sn_ifd, 8) != 1 ||
			EVP_DigestUpdate(mdctx, rnd_icc, 8) != 1 ||
			EVP_DigestUpdate(mdctx, priv->dh_y_icc, 256) != 1 ||
			EVP_DigestUpdate(mdctx, priv->dh_g, 256) != 1 ||
			EVP_DigestUpdate(mdctx, priv->dh_p, 256) != 1 ||
			EVP_DigestUpdate(mdctx, priv->dh_q, 32) != 1 ||
			EVP_DigestFinal_ex(mdctx, digest, NULL) != 1)
		goto out;

	to_sign[0] = 0x6A;
	memcpy(to_sign + 1, prnd, 222);
	memcpy(to_sign + 223, digest, 32);
	to_sign[255] = 0xBC;

	if (cie_rsa_raw(cie_ts_module, 256, cie_ts_privexp, 256,
			    to_sign, 256, sign_resp, 256, 0) != SC_SUCCESS)
		goto out;
	memcpy(ch_resp, sn_ifd, 8);
	memcpy(ch_resp + 8, sign_resp, 256);

	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x82, 0x00, 0x00);
	apdu.data = ch_resp;
	apdu.datalen = sizeof(ch_resp);
	apdu.lc = sizeof(ch_resp);
	apdu.flags |= SC_APDU_FLAGS_CHAINING;
	if (sc_transmit_apdu(card, &apdu) != SC_SUCCESS || apdu.sw1 != 0x90)
		goto out;

	/* 5. INTERNAL AUTHENTICATE */
	{
		u8 mse_ia[] = {0x84, 0x01, 0x82, 0x80, 0x01, 0x9B};
		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0x41, 0xA4);
		apdu.data = mse_ia;
		apdu.datalen = sizeof(mse_ia);
		apdu.lc = sizeof(mse_ia);
		if (sc_transmit_apdu(card, &apdu) != SC_SUCCESS || apdu.sw1 != 0x90)
			goto out;

		if (RAND_bytes(rnd_ifd, 8) != 1)
			goto out;
		sc_format_apdu_ex(&apdu, 0x00, 0x88, 0x00, 0x00, rnd_ifd, 8, int_resp, sizeof(int_resp));
		apdu.le = 0;
		if (sc_transmit_apdu(card, &apdu) != SC_SUCCESS || apdu.sw1 != 0x90 || apdu.resplen < 264)
			goto out;

		if (cie_rsa_raw(priv->dapp_mod, 256, priv->dapp_exp, priv->dapp_exp_len,
				    int_resp + 8, 256, int_plain, 256, 1) != SC_SUCCESS ||
				int_plain[0] != 0x6A || int_plain[255] != 0xBC)
			goto out;

		if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) != 1 ||
				EVP_DigestUpdate(mdctx, int_plain + 1, 222) != 1 ||
				EVP_DigestUpdate(mdctx, priv->dh_y_icc, 256) != 1 ||
				EVP_DigestUpdate(mdctx, int_resp, 8) != 1 ||
				EVP_DigestUpdate(mdctx, rnd_ifd, 8) != 1 ||
				EVP_DigestUpdate(mdctx, priv->dh_y_ifd, 256) != 1 ||
				EVP_DigestUpdate(mdctx, priv->dh_g, 256) != 1 ||
				EVP_DigestUpdate(mdctx, priv->dh_p, 256) != 1 ||
				EVP_DigestUpdate(mdctx, priv->dh_q, 32) != 1 ||
				EVP_DigestFinal_ex(mdctx, calc_hash, NULL) != 1)
			goto out;

		if (CRYPTO_memcmp(calc_hash, int_plain + 223, 32) != 0)
			goto out;
	}

	if (sm) {
		memcpy(sm->ssc, rnd_icc + 4, 4);
		memcpy(sm->ssc + 4, rnd_ifd + 4, 4);
	}
	r = SC_SUCCESS;

out:
	EVP_MD_CTX_free(mdctx);
	sc_mem_clear(to_sign, sizeof(to_sign));
	sc_mem_clear(prnd, sizeof(prnd));
	sc_mem_clear(int_plain, sizeof(int_plain));
	return r;
}

static int
cie_sm_active(sc_card_t *card)
{
	return card->sm_ctx.sm_mode == SM_MODE_TRANSMIT &&
	       card->sm_ctx.info.cmd_data != NULL;
}

static void
cie_session_stop(sc_card_t *card)
{
	struct cie_priv *priv = CIE_DATA(card);

	sc_sm_stop(card);
	card->max_send_size = CIE_PLAIN_SEND_SIZE;
	if (priv) {
		priv->sec_env_valid = 0;
		priv->reader_reset = 0;
	}
}

static int
cie_handshake(sc_card_t *card)
{
	struct cie_priv *priv = CIE_DATA(card);
	int r;

	cie_session_stop(card);

	r = cie_select_df(card, priv->family, 0);
	LOG_TEST_RET(card->ctx, r, "Failed to select CIE DF_CIE");

	r = cie_read_dapp_keys(card, priv);
	LOG_TEST_RET(card->ctx, r, "Failed to read CIE DAPP keys");

	r = cie_read_dh_params(card, priv);
	LOG_TEST_RET(card->ctx, r, "Failed to read CIE DH parameters");

	r = cie_establish_dh_sm(card, priv);
	LOG_TEST_RET(card->ctx, r, "Failed to establish CIE Secure Messaging");

	r = cie_mutual_auth(card, priv);
	if (r != SC_SUCCESS) {
		cie_session_stop(card);
		LOG_FUNC_RETURN(card->ctx, r);
	}
	return SC_SUCCESS;
}

static int
cie_ensure_sm(sc_card_t *card)
{
	struct cie_priv *priv = CIE_DATA(card);
	int r;

	if (cie_sm_active(card))
		return SC_SUCCESS;

	if (!priv->reader_reset) {
		r = sc_reset(card, 0);
		if (r != SC_SUCCESS)
			return r;
	}
	return cie_handshake(card);
}

static int
cie_reader_lock_obtained(sc_card_t *card, int was_reset)
{
	if (was_reset && CIE_DATA(card)) {
		cie_session_stop(card);
		CIE_DATA(card)->reader_reset = 1;
	}
	return SC_SUCCESS;
}

static int
cie_logout(sc_card_t *card)
{
	int r;

	cie_session_stop(card);
	r = sc_reset(card, 0);
	if (r != SC_SUCCESS)
		return r;
	return cie_handshake(card);
}

static int
cie_select_file(sc_card_t *card, const struct sc_path *path,
		struct sc_file **file_out)
{
	unsigned int fid;
	int r;

	if (file_out)
		*file_out = NULL;
	if (!path || path->len < 2 || path->type == SC_PATH_TYPE_DF_NAME)
		return SC_ERROR_INVALID_ARGUMENTS;

	fid = ((unsigned int)path->value[path->len - 2] << 8) | path->value[path->len - 1];

	/* 3F00 is virtual in PKCS#15 emulation; real EFs are selected under DF_CIE */
	if (fid != 0x3F00) {
		u8 f[2] = {(u8)(fid >> 8), (u8)fid};
		u8 fci[256];
		sc_apdu_t apdu;

		r = cie_ensure_sm(card);
		LOG_TEST_RET(card->ctx, r, "SM restore failed before SELECT");

		sc_format_apdu_ex(&apdu, 0x00, 0xA4, 0x02, 0x04, f, 2, fci, sizeof(fci));
		apdu.le = 0;
		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "SELECT EF failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "SELECT EF SW error");
	}

	if (file_out) {
		sc_file_t *file = sc_file_new();
		if (!file)
			return SC_ERROR_OUT_OF_MEMORY;
		file->path = *path;
		file->id = fid;
		file->type = (fid == 0x3F00) ? SC_FILE_TYPE_DF : SC_FILE_TYPE_WORKING_EF;
		file->ef_structure = SC_FILE_EF_TRANSPARENT;
		file->size = (fid == 0x3F00) ? 0 : 4096;
		*file_out = file;
	}
	return SC_SUCCESS;
}

static int
cie_read_binary(sc_card_t *card, unsigned int idx, u8 *buf,
		size_t count, unsigned long *flags)
{
	return sc_get_iso7816_driver()->ops->read_binary(
			card, idx, buf, MIN(count, (size_t)CIE_MAX_READ_SIZE), flags);
}

static struct cie_sm_priv *
cie_sm_data(sc_card_t *card)
{
	struct iso_sm_ctx *ctx = card->sm_ctx.info.cmd_data;

	return cie_sm_active(card) ? ctx->priv_data : NULL;
}

static int
cie_is_sm_error(int r)
{
	return r == SC_ERROR_ASN1_OBJECT_NOT_FOUND ||
	       r == SC_ERROR_SM_AUTHENTICATION_FAILED ||
	       r == SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
}

static void
cie_pin_get_info(sc_card_t *card, u8 ref, struct sc_pin_cmd_data *data)
{
	u8 id = ref & 0x7F;
	u8 req[] = {0x4D, 0x08, 0x70, 0x06, 0xBF, 0x81, id, 0x02, IASECC_DOCP_TAG, 0x80};
	u8 resp[256] = {0};
	sc_apdu_t apdu;
	const u8 *p, *val;
	size_t plen = 0, vallen = 0;
	struct cie_sm_priv *sm = cie_sm_data(card);

	data->pin1.max_tries = (ref == CIE_PUK_REF) ? 10 : 3;
	data->pin1.tries_left = -1;
	data->pin1.logged_in = (ref == CIE_PIN_REF && !sm)
					       ? SC_PIN_STATE_LOGGED_OUT
					       : SC_PIN_STATE_UNKNOWN;

	if (!sm)
		return;

	/* Polling with a stale SM channel can disrupt another client's login. */
	if (ref == CIE_PIN_REF && sm->pin_verified) {
		data->pin1.logged_in = SC_PIN_STATE_LOGGED_IN;
		return;
	}

	sc_format_apdu(card, &apdu, SC_APDU_CASE_4_SHORT, 0xCB, 0x3F, 0xFF);
	apdu.data = req;
	apdu.datalen = sizeof(req);
	apdu.lc = sizeof(req);
	apdu.resp = resp;
	apdu.resplen = sizeof(resp);
	apdu.le = 256;

	if (sc_transmit_apdu(card, &apdu) == SC_SUCCESS && apdu.sw1 == 0x90) {
		p = resp;
		plen = apdu.resplen;
		val = sc_asn1_find_tag(card->ctx, p, plen, 0x70, &vallen);
		if (val) {
			p = val;
			plen = vallen;
		}
		val = sc_asn1_find_tag(card->ctx, p, plen, 0xBF8100 | id, &vallen);
		if (val) {
			p = val;
			plen = vallen;
		}
		val = sc_asn1_find_tag(card->ctx, p, plen, IASECC_DOCP_TAG, &vallen);
		if (val) {
			p = val;
			plen = vallen;
		}
		val = sc_asn1_find_tag(card->ctx, p, plen, IASECC_DOCP_TAG_TRIES_MAXIMUM, &vallen);
		if (val && vallen == 1)
			data->pin1.max_tries = val[0];
		val = sc_asn1_find_tag(card->ctx, p, plen, IASECC_DOCP_TAG_TRIES_REMAINING, &vallen);
		if (val && vallen == 1)
			data->pin1.tries_left = val[0];
	}
}

static int
cie_pin_cmd(sc_card_t *card, struct sc_pin_cmd_data *data)
{
	struct cie_sm_priv *sm;
	u8 ref = (u8)data->pin_reference;
	sc_apdu_t apdu;
	int r;

	if (data->flags & SC_PIN_CMD_USE_PINPAD)
		return SC_ERROR_NOT_SUPPORTED;
	if (ref != CIE_PIN_REF && (data->cmd != SC_PIN_CMD_GET_INFO || ref != CIE_PUK_REF))
		return SC_ERROR_NOT_SUPPORTED;

	if (data->cmd == SC_PIN_CMD_GET_INFO) {
		cie_pin_get_info(card, ref, data);
		return SC_SUCCESS;
	}

	if (data->pin1.len != 8 ||
			(data->cmd != SC_PIN_CMD_VERIFY && data->pin2.len != 8))
		return SC_ERROR_INVALID_PIN_LENGTH;

	r = cie_ensure_sm(card);
	LOG_TEST_RET(card->ctx, r, "SM restore failed before PIN command");

	sm = cie_sm_data(card);
	if (sm)
		sm->pin_verified = 0;
	if (data->cmd == SC_PIN_CMD_VERIFY || data->cmd == SC_PIN_CMD_CHANGE) {
		r = sc_get_iso7816_driver()->ops->pin_cmd(card, data);
		if (cie_is_sm_error(r) && cie_handshake(card) == SC_SUCCESS) {
			struct sc_pin_cmd_data pin_info = {0};

			cie_pin_get_info(card, CIE_PIN_REF, &pin_info);
			if (pin_info.pin1.tries_left > 1)
				r = sc_get_iso7816_driver()->ops->pin_cmd(card, data);
		}
		sm = cie_sm_data(card);
		if (sm && r == SC_SUCCESS && data->cmd == SC_PIN_CMD_VERIFY)
			sm->pin_verified = 1;
		return r;
	}

	if (data->cmd == SC_PIN_CMD_UNBLOCK) {
		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x20, 0x00, CIE_PUK_REF);
		apdu.data = data->pin1.data;
		apdu.datalen = 8;
		apdu.lc = 8;
		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "VERIFY PUK failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "VERIFY PUK SW error");

		sc_format_apdu(card, &apdu, SC_APDU_CASE_1, 0x2C, 0x03, ref);
		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "RESET RETRY COUNTER failed");
		LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "RESET RETRY SW error");

		sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x2C, 0x02, ref);
		apdu.data = data->pin2.data;
		apdu.datalen = 8;
		apdu.lc = 8;
		r = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, r, "SET NEW PIN failed");
		return sc_check_sw(card, apdu.sw1, apdu.sw2);
	}

	return SC_ERROR_NOT_SUPPORTED;
}

static int
cie_set_security_env(sc_card_t *card, const sc_security_env_t *env, int se_num)
{
	struct cie_priv *priv = CIE_DATA(card);

	(void)se_num;
	if (env->operation != SC_SEC_OPERATION_SIGN &&
			env->operation != SC_SEC_OPERATION_AUTHENTICATE)
		return SC_ERROR_NOT_SUPPORTED;
	if (env->key_ref_len != 1 || env->key_ref[0] != CIE_SIGN_KEY_REF)
		return SC_ERROR_NOT_SUPPORTED;

	priv->sec_env = *env;
	priv->sec_env_valid = 1;
	return SC_SUCCESS;
}

static int
cie_compute_signature(sc_card_t *card, const u8 *data, size_t datalen,
		u8 *out, size_t outlen)
{
	struct cie_priv *priv = CIE_DATA(card);
	const u8 mse_sign[] = {0x80, 0x01, 0x02, 0x84, 0x01, CIE_SIGN_KEY_REF};
	u8 encoded[512];
	unsigned long flags, hash;
	sc_apdu_t apdu;
	int r;

	if (!cie_sm_active(card))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	if (!priv->sec_env_valid)
		return SC_ERROR_SM_NOT_INITIALIZED;
	if (!out || !data || outlen < 256)
		return SC_ERROR_BUFFER_TOO_SMALL;

	flags = priv->sec_env.algorithm_flags;
	hash = flags & SC_ALGORITHM_RSA_HASHES & ~SC_ALGORITHM_RSA_HASH_NONE;
	if (hash != 0) {
		size_t elen = sizeof(encoded);
		r = sc_pkcs1_encode(card->ctx, hash | SC_ALGORITHM_RSA_PAD_NONE,
				data, datalen, encoded, &elen, 2048, NULL);
		LOG_TEST_RET(card->ctx, r, "sc_pkcs1_encode failed");
		data = encoded;
		datalen = elen;
	}
	if (datalen == 0 || datalen > 245)
		return SC_ERROR_INVALID_ARGUMENTS;

	sc_format_apdu(card, &apdu, SC_APDU_CASE_3_SHORT, 0x22, 0x41, 0xA4);
	apdu.data = mse_sign;
	apdu.datalen = sizeof(mse_sign);
	apdu.lc = sizeof(mse_sign);
	r = sc_transmit_apdu(card, &apdu);
	if (r == SC_SUCCESS)
		r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	if (cie_is_sm_error(r)) {
		/*
		 * Another concurrent application may have renegotiated SM on the
		 * card, invalidating our SM session and PIN state. Re-establish SM
		 * so PKCS#11 can transparently re-authenticate via PIN cache, but
		 * only when enough PIN retries remain to avoid locking the card.
		 */
		if (cie_handshake(card) == SC_SUCCESS) {
			struct sc_pin_cmd_data pin_info = {0};

			cie_pin_get_info(card, CIE_PIN_REF, &pin_info);
			if (pin_info.pin1.tries_left > 1)
				return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
			if (r == SC_ERROR_SECURITY_STATUS_NOT_SATISFIED)
				r = SC_ERROR_NOT_ALLOWED;
		}
	}
	LOG_TEST_RET(card->ctx, r, "MSE SET SIGN failed");

	sc_format_apdu_ex(&apdu, 0x00, 0x88, 0x00, 0x00, data, datalen, out, outlen);
	apdu.le = 0;
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "INTERNAL AUTHENTICATE (SIGN) failed");
	LOG_TEST_RET(card->ctx, sc_check_sw(card, apdu.sw1, apdu.sw2), "SIGN SW error");

	return (apdu.resplen == 256) ? 256 : SC_ERROR_INVALID_DATA;
}

static int
cie_finish(sc_card_t *card)
{
	struct cie_priv *priv = CIE_DATA(card);

	cie_session_stop(card);
	if (priv) {
		sc_mem_clear(priv, sizeof(*priv));
		free(priv);
		card->drv_data = NULL;
	}
	return SC_SUCCESS;
}

int
iasecc_cie_init(sc_card_t *card)
{
	static const char *const family_names[] = {
			"unknown", "Gemalto", "NXP", "STMicroelectronics", "ITJ4"};
	struct cie_priv *priv = calloc(1, sizeof(*priv));
	unsigned long flags;
	int r;

	if (!priv)
		return SC_ERROR_OUT_OF_MEMORY;

	card->drv_data = priv;
	priv->family = cie_detect_family(card, NULL);
	if (priv->family == CIE_CHIP_UNKNOWN) {
		cie_finish(card);
		return SC_ERROR_INVALID_CARD;
	}

	sc_log(card->ctx, "CIE 3.0 chip family: %s", family_names[priv->family]);

	card->name = "Italian CIE 3.0";
	card->max_recv_size = 256;
	card->max_send_size = CIE_PLAIN_SEND_SIZE;

	flags = SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01 |
		SC_ALGORITHM_RSA_HASH_NONE | SC_ALGORITHM_RSA_HASH_SHA1 |
		SC_ALGORITHM_RSA_HASH_SHA224 | SC_ALGORITHM_RSA_HASH_SHA256 |
		SC_ALGORITHM_RSA_HASH_SHA384 | SC_ALGORITHM_RSA_HASH_SHA512;
	r = _sc_card_add_rsa_alg(card, 2048, flags, 0x10001);
	if (r != SC_SUCCESS) {
		cie_finish(card);
		return r;
	}

	sc_free_apps(card);
	card->app_count = 0;

	r = cie_handshake(card);
	if (r != SC_SUCCESS)
		cie_finish(card);
	return r;
}

static int
cie_card_ctl(sc_card_t *card, unsigned long cmd, void *ptr)
{
	switch (cmd) {
	case SC_CARDCTL_GET_SERIALNR:
		if (!ptr || card->serialnr.len == 0)
			return SC_ERROR_OBJECT_NOT_FOUND;
		memcpy(ptr, &card->serialnr, sizeof(card->serialnr));
		return SC_SUCCESS;
	}
	return SC_ERROR_NOT_SUPPORTED;
}

void
iasecc_cie_bind_ops(sc_card_t *card)
{
	*card->ops = *sc_get_iso7816_driver()->ops;

	card->ops->get_response = cie_get_response;
	card->ops->finish = cie_finish;
	card->ops->select_file = cie_select_file;
	card->ops->read_binary = cie_read_binary;
	card->ops->set_security_env = cie_set_security_env;
	card->ops->compute_signature = cie_compute_signature;
	card->ops->pin_cmd = cie_pin_cmd;
	card->ops->logout = cie_logout;
	card->ops->card_ctl = cie_card_ctl;
	card->ops->card_reader_lock_obtained = cie_reader_lock_obtained;

	/* Disable write and record operations not supported by CIE 3.0 */
	card->ops->write_binary = NULL;
	card->ops->update_binary = NULL;
	card->ops->erase_binary = NULL;
	card->ops->write_record = NULL;
	card->ops->append_record = NULL;
	card->ops->update_record = NULL;
	card->ops->get_challenge = NULL;
}

#else

int
iasecc_cie_match_card(sc_card_t *card)
{
	(void)card;
	return 0;
}

int
iasecc_cie_init(sc_card_t *card)
{
	sc_log(card->ctx, "CIE 3.0 support requires OpenSSL and SM");
	return SC_ERROR_NOT_SUPPORTED;
}

void
iasecc_cie_bind_ops(sc_card_t *card)
{
	(void)card;
}

#endif /* ENABLE_OPENSSL && ENABLE_SM */
