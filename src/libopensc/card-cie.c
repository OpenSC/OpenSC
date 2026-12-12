/*
 * card-cie.c: Driver for the Italian CIE 3.0 (IAS/ECC) electronic identity
 * card.
 *
 * Copyright (C) 2026  Giuseppe Marino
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
 * CIE 3.0 - Specifiche Chip, version 1.0, sections 6.8-6.10 and Annex A.
 * https://www.cartaidentita.interno.gov.it/downloads/2021/03/cie_3.0_-_specifiche_chip.pdf
 *
 * The IAS implementation in https://github.com/italia/cie-middleware-linux
 * (cie-pkcs11/CSP/IAS.cpp) provides the card-specific APDU sequences.
 * DAPP proves possession of the key corresponding to EF.Int.Kpub (1004).
 * By default, EF.SOD authenticates the key before DAPP (section 6.10.5).
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef ENABLE_OPENSSL

#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#ifndef OPENSSL_NO_CMS
#include <openssl/cms.h>
#endif
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>

#include "internal.h"

#include "asn1.h"
#include "cards.h"
#include "cie.h"

#define CIE_BUF_SIZE 1024
#define CIE_MAX_DO   600

#define CIE_SOD_MAX_SIZE  16384
#define CIE_CERT_MAX_SIZE 4096

enum cie_digest {
	CIE_DIGEST_DH,
	CIE_DIGEST_SERIAL,
	CIE_DIGEST_CERT,
	CIE_DIGEST_DAPP,
	CIE_DIGEST_COUNT
};

struct cie_sod {
	const EVP_MD *md;
	u8 digest[CIE_DIGEST_COUNT][EVP_MAX_MD_SIZE];
};

struct cie_priv {
	const char *csca_file;
#ifdef _WIN32
	char csca_path[PATH_MAX];
#endif
	struct cie_sod sod;
	size_t cert_len;
	int cert_selected;
	int family;
	int sm_ready;
	int reader_reset;

	unsigned char enc_key[16];
	unsigned char mac_key[16];
	unsigned char ssc[8];

	unsigned char dh_p[CIE_MAX_RSA_BYTES];
	size_t dh_p_len;
	unsigned char dh_g[CIE_MAX_RSA_BYTES];
	size_t dh_g_len;
	unsigned char dh_q[CIE_MAX_RSA_BYTES];
	size_t dh_q_len;
	unsigned char dh_pub[CIE_MAX_RSA_BYTES];
	size_t dh_pub_len;
	unsigned char dh_icc_pub[CIE_MAX_RSA_BYTES];
	size_t dh_icc_pub_len;

	unsigned char dapp_mod[CIE_MAX_RSA_BYTES];
	size_t dapp_mod_len;
	unsigned char dapp_exp[CIE_MAX_RSA_BYTES];
	size_t dapp_exp_len;

	unsigned char ext_mod[CIE_MAX_RSA_BYTES];
	size_t ext_mod_len;
	unsigned char ext_exp[CIE_MAX_RSA_BYTES];
	size_t ext_exp_len;
	unsigned char ext_chr[64];
	size_t ext_chr_len;
	unsigned char ext_cha[64];
	size_t ext_cha_len;

	sc_security_env_t sec_env;
	int sec_env_valid;
};

#define DRVDATA(card) ((struct cie_priv *)((card)->drv_data))

/*
 * The terminal key material is published with the official middleware
 * (cie-pkcs11/CSP/IAS.cpp and ExtAuthKey.cpp, BSD-3-Clause). It is shared
 * by all terminals and cannot establish the identity of a particular one.
 *
 * Copyright (c) 2017-2022, Istituto Poligrafico e Zecca dello Stato
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

static const u8 cie_ext_auth_priv_exp[256] = {
		0x18, 0x6B, 0x31, 0x48, 0x8C, 0x25, 0xDC, 0xF8, 0x5D, 0x95, 0x3D, 0x36,
		0x30, 0xC0, 0xD0, 0x73, 0xBA, 0x1C, 0x6A, 0xA2, 0x45, 0x81, 0xAD, 0x25,
		0x4F, 0x3B, 0x67, 0x19, 0xC5, 0xD7, 0x2C, 0xCA, 0x3E, 0x5C, 0xDC, 0x5A,
		0x1E, 0x53, 0x16, 0x57, 0x8D, 0x75, 0x95, 0x4F, 0xF7, 0x3B, 0x23, 0x7B,
		0x53, 0x2C, 0x9F, 0x8D, 0xE4, 0xA2, 0xC4, 0xC9, 0x11, 0x38, 0x5A, 0x23,
		0xE6, 0x3E, 0x33, 0xE4, 0x7E, 0xE4, 0x5E, 0x66, 0xEF, 0xD4, 0x9B, 0x18,
		0xE0, 0x2C, 0xFF, 0x87, 0x59, 0x8C, 0x39, 0x10, 0x9E, 0x8F, 0x86, 0xA6,
		0x6B, 0xC3, 0x30, 0x24, 0x9C, 0xE3, 0xFC, 0xAD, 0x65, 0x5D, 0xCD, 0xBF,
		0x98, 0xC9, 0xC5, 0xE4, 0x79, 0x32, 0x1A, 0xF5, 0x3B, 0x51, 0x7D, 0x04,
		0x10, 0x61, 0x88, 0x0A, 0x64, 0x7B, 0xBE, 0x0F, 0xF8, 0x13, 0x68, 0x34,
		0x70, 0xE6, 0xC5, 0x00, 0x94, 0xCE, 0x81, 0xD0, 0x64, 0xE2, 0x04, 0xE3,
		0x51, 0xBD, 0x3A, 0xE0, 0xA7, 0x94, 0x7D, 0x8E, 0x91, 0xC3, 0xFD, 0x5C,
		0x0A, 0x15, 0x23, 0x3C, 0x34, 0x9A, 0x52, 0x15, 0xA4, 0xE6, 0x6E, 0x21,
		0xC5, 0xD3, 0x34, 0x98, 0xE7, 0x19, 0x91, 0xEA, 0x24, 0x47, 0x3B, 0x29,
		0xF1, 0x47, 0x5F, 0x6F, 0xD9, 0xBE, 0x39, 0x96, 0xE1, 0x9B, 0xD4, 0x74,
		0xFA, 0xD1, 0xB4, 0x1E, 0xA0, 0xDC, 0xD2, 0xFC, 0x16, 0xC9, 0xBF, 0xFA,
		0x07, 0x1B, 0xFE, 0xC1, 0xB2, 0x24, 0x15, 0x18, 0x48, 0x11, 0xC1, 0x98,
		0x5F, 0xBF, 0xE3, 0xE7, 0xB4, 0xF4, 0x4A, 0x4B, 0x3C, 0x8D, 0xFA, 0xB4,
		0xD9, 0x0C, 0xEC, 0xFC, 0x5E, 0x60, 0x8D, 0x67, 0x3E, 0x67, 0x62, 0xC6,
		0x2C, 0xB7, 0x98, 0x34, 0x12, 0x71, 0x14, 0x9B, 0xA6, 0x88, 0x16, 0x2E,
		0xC7, 0xD0, 0xE3, 0x46, 0x8F, 0x65, 0xA9, 0x4A, 0xB4, 0xAD, 0x1A, 0xB6,
		0x7E, 0x37, 0xBF, 0xC1};

static const u8 cie_dapp_module[256] = {
		0xBA, 0x28, 0x37, 0xAB, 0x4C, 0x6B, 0xB8, 0x27, 0x57, 0x7B, 0xFF, 0x4E,
		0xB7, 0xB1, 0xE4, 0x9C, 0xDD, 0xE0, 0xF1, 0x66, 0x14, 0xD1, 0xEF, 0x24,
		0xC1, 0xB7, 0x5C, 0xF7, 0x0F, 0xB1, 0x2C, 0xD1, 0x8F, 0x4D, 0x14, 0xE2,
		0x81, 0x4B, 0xA4, 0x87, 0x7E, 0xA8, 0x00, 0xE1, 0x75, 0x90, 0x60, 0x76,
		0xB5, 0x62, 0xBA, 0x53, 0x59, 0x73, 0xC5, 0xD8, 0xB3, 0x78, 0x05, 0x1D,
		0x8A, 0xFC, 0x74, 0x07, 0xA1, 0xD9, 0x19, 0x52, 0x9E, 0x03, 0xC1, 0x06,
		0xCD, 0xA1, 0x8D, 0x69, 0x9A, 0xFB, 0x0D, 0x8A, 0xB4, 0xFD, 0xDD, 0x9D,
		0xC7, 0x19, 0x15, 0x9A, 0x50, 0xDE, 0x94, 0x68, 0xF0, 0x2A, 0xB1, 0x03,
		0xE2, 0x82, 0xA5, 0x0E, 0x71, 0x6E, 0xC2, 0x3C, 0xDA, 0x5B, 0xFC, 0x4A,
		0x23, 0x2B, 0x09, 0xA4, 0xB2, 0xC7, 0x07, 0x45, 0x93, 0x95, 0x49, 0x09,
		0x9B, 0x44, 0x83, 0xCB, 0xAE, 0x62, 0xD0, 0x09, 0x96, 0x74, 0xDB, 0xF6,
		0xF3, 0x9B, 0x72, 0x23, 0xA9, 0x9D, 0x88, 0xE3, 0x3F, 0x1A, 0x0C, 0xDE,
		0xDE, 0xEB, 0xBD, 0xC3, 0x55, 0x17, 0xAB, 0xE9, 0x88, 0x0A, 0xAB, 0x24,
		0x0E, 0x1E, 0xA1, 0x66, 0x28, 0x3A, 0x27, 0x4A, 0x9A, 0xD9, 0x3B, 0x4B,
		0x1D, 0x19, 0xF3, 0x67, 0x9F, 0x3E, 0x8B, 0x5F, 0xF6, 0xA1, 0xE0, 0xED,
		0x73, 0x6E, 0x84, 0xD5, 0xAB, 0xE0, 0x3C, 0x59, 0xE7, 0x34, 0x6B, 0x42,
		0x18, 0x75, 0x5D, 0x75, 0x36, 0x6C, 0xBF, 0x41, 0x36, 0xF0, 0xA2, 0x6C,
		0x3D, 0xC7, 0x0A, 0x69, 0xAB, 0xAA, 0xF6, 0x6E, 0x13, 0xA1, 0xB2, 0xFA,
		0xAD, 0x05, 0x2C, 0xA6, 0xEC, 0x9C, 0x51, 0xE2, 0xAE, 0xD1, 0x4D, 0x16,
		0xE0, 0x90, 0x25, 0x4D, 0xC3, 0xF6, 0x4E, 0xA2, 0xBD, 0x8A, 0x83, 0x6B,
		0xBA, 0x99, 0xDE, 0xFA, 0xCB, 0xA3, 0xA6, 0x13, 0xAE, 0xED, 0xD9, 0x3A,
		0x96, 0x15, 0x27, 0x3D};

static const u8 cie_dapp_priv_exp[256] = {
		0x47, 0x16, 0xC2, 0xA3, 0x8C, 0xCC, 0x7A, 0x07, 0xB4, 0x15, 0xEB, 0x1A,
		0x61, 0x75, 0xF2, 0xAA, 0xA0, 0xE4, 0x9C, 0xEA, 0xF1, 0xBA, 0x75, 0xCB,
		0xA0, 0x9A, 0x68, 0x4B, 0x04, 0xD8, 0x11, 0x18, 0x79, 0xD3, 0xE2, 0xCC,
		0xD8, 0xB9, 0x4D, 0x3C, 0x5C, 0xF6, 0xC5, 0x57, 0x53, 0xF0, 0xED, 0x95,
		0x87, 0x91, 0x0B, 0x3C, 0x77, 0x25, 0x8A, 0x01, 0x46, 0x0F, 0xE8, 0x4C,
		0x2E, 0xDE, 0x57, 0x64, 0xEE, 0xBE, 0x9C, 0x37, 0xFB, 0x95, 0xCD, 0x69,
		0xCE, 0xAF, 0x09, 0xF4, 0xB1, 0x35, 0x7C, 0x27, 0x63, 0x14, 0xAB, 0x43,
		0xEC, 0x5B, 0x3C, 0xEF, 0xB0, 0x40, 0x3F, 0x86, 0x8F, 0x68, 0x8E, 0x2E,
		0xC0, 0x9A, 0x49, 0x73, 0xE9, 0x87, 0x75, 0x6F, 0x8D, 0xA7, 0xA1, 0x01,
		0xA2, 0xCA, 0x75, 0xA5, 0x4A, 0x8C, 0x4C, 0xCF, 0x9A, 0x1B, 0x61, 0x47,
		0xE4, 0xDE, 0x56, 0x42, 0x3A, 0xF7, 0x0B, 0x20, 0x67, 0x17, 0x9C, 0x5E,
		0xEB, 0x64, 0x68, 0x67, 0x86, 0x34, 0x78, 0xD7, 0x52, 0xC7, 0xF4, 0x12,
		0xDB, 0x27, 0x75, 0x41, 0x57, 0x5A, 0xA0, 0x61, 0x9D, 0x30, 0xBC, 0xCC,
		0x8D, 0x87, 0xE6, 0x17, 0x0B, 0x33, 0x43, 0x9A, 0x2C, 0x93, 0xF2, 0xD9,
		0x7E, 0x18, 0xC0, 0xA8, 0x23, 0x43, 0xA6, 0x01, 0x2A, 0x5B, 0xB1, 0x82,
		0x28, 0x08, 0xF0, 0x1B, 0x5C, 0xFD, 0x85, 0x67, 0x3A, 0xC0, 0x96, 0x4C,
		0x5F, 0x3C, 0xFD, 0x2D, 0xAF, 0x81, 0x42, 0x35, 0x97, 0x64, 0xA9, 0xAD,
		0xB9, 0xE3, 0xF7, 0x6D, 0xB6, 0x13, 0x46, 0x1C, 0x1B, 0xC9, 0x13, 0xDC,
		0x9A, 0xC0, 0xAB, 0x50, 0xD3, 0x65, 0xF7, 0x7C, 0xB9, 0x31, 0x94, 0xC9,
		0x8A, 0xA9, 0x66, 0xD8, 0x9C, 0xDD, 0x55, 0x51, 0x25, 0xA5, 0xE5, 0x9E,
		0xCF, 0x4F, 0xA3, 0xF0, 0xC3, 0xFD, 0x61, 0x0C, 0xD3, 0xD0, 0x56, 0x43,
		0x93, 0x38, 0xFD, 0x81};

struct cie_tlv {
	unsigned int tag;
	int constructed;
	const u8 *val;
	size_t len;
};

static const u8 cie_aid[] = CIE_AID;
static const u8 cie_ias_aid[] = CIE_IAS_AID;
static const u8 cie_term_pubexp[] = {0x00, 0x01, 0x00, 0x01};
static const u8 cie_sn_ifd[] = {0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
static const u8 cie_dapp_oid[] = {0x2A, 0x81, 0x22, 0xF4, 0x2A, 0x02, 0x04, 0x01, 0x04};

static int cie_match_card(sc_card_t *card);
static int cie_init(sc_card_t *card);
static int cie_finish(sc_card_t *card);
static int cie_select_file(sc_card_t *card, const struct sc_path *path,
		struct sc_file **file_out);
static int cie_read_binary(sc_card_t *card, unsigned int idx,
		u8 *buf, size_t count, unsigned long *flags);
static int cie_set_security_env(sc_card_t *card,
		const sc_security_env_t *env, int se_num);
static int cie_compute_signature(sc_card_t *card, const u8 *data,
		size_t datalen, u8 *out, size_t outlen);
static int cie_pin_cmd(sc_card_t *card, struct sc_pin_cmd_data *data);
static int cie_logout(sc_card_t *card);

static struct sc_card_operations cie_ops;
static struct sc_card_driver cie_drv = {
		"CIE 3.0",
		"cie",
		&cie_ops,
		NULL, 0, NULL};

static void
cie_invalidate_session(struct cie_priv *priv)
{
	priv->sm_ready = 0;
	priv->reader_reset = 0;
	priv->cert_len = 0;
	priv->cert_selected = 0;
	sc_mem_clear(&priv->sod, sizeof(priv->sod));
	priv->sec_env_valid = 0;
	sc_mem_clear(priv->enc_key, sizeof(priv->enc_key));
	sc_mem_clear(priv->mac_key, sizeof(priv->mac_key));
	sc_mem_clear(priv->ssc, sizeof(priv->ssc));
}

static int
cie_increment_ssc(unsigned char ssc[8])
{
	int i;

	for (i = 7; i >= 0; i--) {
		ssc[i]++;
		if (ssc[i] != 0)
			return SC_SUCCESS;
	}
	return SC_ERROR_INTERNAL;
}

static int
cie_iso_pad(unsigned char *buf, size_t *len, size_t cap)
{
	size_t n = *len;

	if (n + 8 > cap)
		return SC_ERROR_BUFFER_TOO_SMALL;
	buf[n++] = 0x80;
	while (n % 8 != 0)
		buf[n++] = 0x00;
	*len = n;
	return SC_SUCCESS;
}

static int
cie_iso_unpad(const unsigned char *buf, size_t len, size_t *outlen)
{
	size_t i = len;

	while (i > 0 && len - i < 8) {
		i--;
		if (buf[i] == 0x80) {
			*outlen = i;
			return SC_SUCCESS;
		}
		if (buf[i] != 0x00)
			return SC_ERROR_INVALID_DATA;
	}
	return SC_ERROR_INVALID_DATA;
}

static int
cie_sha256(sc_context_t *ctx, const unsigned char *in, size_t inlen,
		unsigned char out[32])
{
	EVP_MD_CTX *mdctx = NULL;
	EVP_MD *md = NULL;
	unsigned int outlen = 0;
	int rv = SC_ERROR_INTERNAL;

	mdctx = EVP_MD_CTX_new();
	md = sc_evp_md(ctx, "SHA256");
	if (!mdctx || !md)
		goto done;
	if (EVP_DigestInit_ex(mdctx, md, NULL) != 1)
		goto done;
	if (inlen > 0 && EVP_DigestUpdate(mdctx, in, inlen) != 1)
		goto done;
	if (EVP_DigestFinal_ex(mdctx, out, &outlen) != 1 || outlen != 32)
		goto done;
	rv = SC_SUCCESS;
done:
	sc_evp_md_free(md);
	EVP_MD_CTX_free(mdctx);
	return rv;
}

static int
cie_3des_cbc(sc_context_t *ctx, const unsigned char key[16],
		const unsigned char *in, size_t len, unsigned char *out, int enc)
{
	EVP_CIPHER_CTX *cctx = NULL;
	EVP_CIPHER *cipher = NULL;
	unsigned char iv[8] = {0};
	int outl = 0, tmplen = 0;
	int rv = SC_ERROR_INTERNAL;

	if (len % 8 != 0)
		return SC_ERROR_INVALID_ARGUMENTS;
	cctx = EVP_CIPHER_CTX_new();
	cipher = sc_evp_cipher(ctx, "DES-EDE-CBC");
	if (!cctx || !cipher)
		goto done;
	if (enc) {
		if (EVP_EncryptInit_ex(cctx, cipher, NULL, key, iv) != 1 ||
				EVP_CIPHER_CTX_set_padding(cctx, 0) != 1 ||
				EVP_EncryptUpdate(cctx, out, &outl, in, (int)len) != 1 ||
				EVP_EncryptFinal_ex(cctx, out + outl, &tmplen) != 1)
			goto done;
	} else {
		if (EVP_DecryptInit_ex(cctx, cipher, NULL, key, iv) != 1 ||
				EVP_CIPHER_CTX_set_padding(cctx, 0) != 1 ||
				EVP_DecryptUpdate(cctx, out, &outl, in, (int)len) != 1 ||
				EVP_DecryptFinal_ex(cctx, out + outl, &tmplen) != 1)
			goto done;
	}
	if ((size_t)(outl + tmplen) != len)
		goto done;
	rv = SC_SUCCESS;
done:
	sc_evp_cipher_free(cipher);
	EVP_CIPHER_CTX_free(cctx);
	return rv;
}

/* ISO 9797-1 MAC algorithm 3 (retail MAC). The caller pads the input. */
static int
cie_mac(sc_context_t *ctx, const unsigned char key[16],
		const unsigned char *in, size_t len, unsigned char out[8])
{
	EVP_CIPHER_CTX *cctx = NULL;
	EVP_CIPHER *cbc3 = NULL;
	unsigned char iv[8] = {0};
	unsigned char cbcbuf[2 * CIE_MAX_DO];
	unsigned char k[24];
	int outl = 0, tmplen = 0;
	int rv = SC_ERROR_INTERNAL;

	if (len < 8 || len % 8 != 0 || len > sizeof(cbcbuf))
		return SC_ERROR_INVALID_ARGUMENTS;
	cctx = EVP_CIPHER_CTX_new();
	cbc3 = sc_evp_cipher(ctx, "DES-EDE3-CBC");
	if (!cctx || !cbc3)
		goto done;

	/* ISO 9797-1 algorithm 3: single DES CBC with K1 over all but the
	 * last block, then 3DES-CBC with K1|K2|K1 over the last block. */
	if (len > 8) {
		memcpy(k, key, 8);
		memcpy(k + 8, key, 8);
		memcpy(k + 16, key, 8);
		if (EVP_EncryptInit_ex(cctx, cbc3, NULL, k, iv) != 1 ||
				EVP_CIPHER_CTX_set_padding(cctx, 0) != 1 ||
				EVP_EncryptUpdate(cctx, cbcbuf, &outl, in,
						(int)(len - 8)) != 1 ||
				EVP_EncryptFinal_ex(cctx, cbcbuf + outl,
						&tmplen) != 1)
			goto done;
		if (outl + tmplen != (int)(len - 8))
			goto done;
		memcpy(iv, cbcbuf + outl - 8, 8);
	}

	memcpy(k, key, 16);
	memcpy(k + 16, key, 8);
	if (EVP_EncryptInit_ex(cctx, cbc3, NULL, k, iv) != 1 ||
			EVP_CIPHER_CTX_set_padding(cctx, 0) != 1 ||
			EVP_EncryptUpdate(cctx, out, &outl, in + len - 8, 8) != 1 ||
			EVP_EncryptFinal_ex(cctx, out + outl, &tmplen) != 1)
		goto done;
	if (outl + tmplen != 8)
		goto done;
	rv = SC_SUCCESS;
done:
	sc_mem_clear(k, sizeof(k));
	sc_evp_cipher_free(cbc3);
	EVP_CIPHER_CTX_free(cctx);
	return rv;
}

static int
cie_mod_exp(const unsigned char *mod, size_t modlen,
		const unsigned char *exp, size_t explen,
		const unsigned char *in, size_t inlen,
		unsigned char *out, size_t *outlen)
{
	BN_CTX *bnctx = NULL;
	BIGNUM *n = NULL, *e = NULL, *x = NULL, *y = NULL;
	int rv = SC_ERROR_INTERNAL;

	if (modlen == 0 || modlen > CIE_MAX_RSA_BYTES || *outlen < modlen)
		return SC_ERROR_BUFFER_TOO_SMALL;
	bnctx = BN_CTX_new();
	n = BN_bin2bn(mod, (int)modlen, NULL);
	e = BN_bin2bn(exp, (int)explen, NULL);
	x = BN_bin2bn(in, (int)inlen, NULL);
	y = BN_new();
	if (!bnctx || !n || !e || !x || !y)
		goto done;
	if (!BN_is_odd(n) || BN_cmp(x, n) >= 0 || BN_is_zero(e)) {
		rv = SC_ERROR_INVALID_DATA;
		goto done;
	}
	BN_set_flags(e, BN_FLG_CONSTTIME);
	if (BN_mod_exp(y, x, e, n, bnctx) != 1)
		goto done;
	if (BN_bn2binpad(y, out, (int)modlen) != (int)modlen)
		goto done;
	*outlen = modlen;
	rv = SC_SUCCESS;
done:
	BN_free(n);
	BN_clear_free(e);
	BN_free(x);
	BN_clear_free(y);
	BN_CTX_free(bnctx);
	return rv;
}

static int
cie_tlv_next(const u8 **pp, const u8 *end, struct cie_tlv *out)
{
	const u8 *p = *pp;
	unsigned int tag, b;
	size_t len, i;

	if (p >= end)
		return SC_ERROR_INVALID_ASN1_OBJECT;
	b = *p++;
	tag = b;
	out->constructed = (b & 0x20) != 0;
	if ((b & 0x1F) == 0x1F) {
		unsigned int n = 0;
		do {
			if (p >= end || n++ >= sizeof(tag) - 1)
				return SC_ERROR_INVALID_ASN1_OBJECT;
			b = *p++;
			tag = (tag << 8) | b;
		} while (b & 0x80);
	}
	if (p >= end)
		return SC_ERROR_INVALID_ASN1_OBJECT;
	b = *p++;
	if (b < 0x80) {
		len = b;
	} else {
		if (b == 0x80 || b == 0xFF)
			return SC_ERROR_INVALID_ASN1_OBJECT;
		len = 0;
		for (i = 0; i < (b & 0x7F); i++) {
			if (p >= end || i > 3)
				return SC_ERROR_INVALID_ASN1_OBJECT;
			len = (len << 8) | *p++;
		}
	}
	if (len > (size_t)(end - p))
		return SC_ERROR_INVALID_ASN1_OBJECT;
	out->tag = tag;
	out->val = p;
	out->len = len;
	*pp = p + len;
	return SC_SUCCESS;
}

static int cie_tlv_put(unsigned char *buf, size_t *pos, size_t cap,
		unsigned int tag, const unsigned char *val, size_t len);

static int
cie_tlv_put_tag(unsigned char *buf, size_t *pos, size_t cap,
		unsigned int tag)
{
	unsigned char tmp[4];
	size_t n = 0, i;

	if (tag > 0xFFFF)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (tag > 0xFF) {
		tmp[n++] = (unsigned char)(tag >> 8);
		tmp[n++] = (unsigned char)(tag & 0xFF);
	} else {
		tmp[n++] = (unsigned char)tag;
	}
	if (*pos + n > cap)
		return SC_ERROR_BUFFER_TOO_SMALL;
	for (i = 0; i < n; i++)
		buf[(*pos)++] = tmp[i];
	return SC_SUCCESS;
}

static int
cie_tlv_put_len(unsigned char *buf, size_t *pos, size_t cap,
		size_t len)
{
	if (len < 0x80) {
		if (*pos + 1 > cap)
			return SC_ERROR_BUFFER_TOO_SMALL;
		buf[(*pos)++] = (unsigned char)len;
	} else if (len < 0x100) {
		if (*pos + 2 > cap)
			return SC_ERROR_BUFFER_TOO_SMALL;
		buf[(*pos)++] = 0x81;
		buf[(*pos)++] = (unsigned char)len;
	} else if (len < 0x10000) {
		if (*pos + 3 > cap)
			return SC_ERROR_BUFFER_TOO_SMALL;
		buf[(*pos)++] = 0x82;
		buf[(*pos)++] = (unsigned char)(len >> 8);
		buf[(*pos)++] = (unsigned char)(len & 0xFF);
	} else {
		return SC_ERROR_BUFFER_TOO_SMALL;
	}
	return SC_SUCCESS;
}

static int
cie_tlv_put(unsigned char *buf, size_t *pos, size_t cap,
		unsigned int tag, const unsigned char *val, size_t len)
{
	int rv;

	rv = cie_tlv_put_tag(buf, pos, cap, tag);
	if (rv < 0)
		return rv;
	rv = cie_tlv_put_len(buf, pos, cap, len);
	if (rv < 0)
		return rv;
	if (*pos + len > cap)
		return SC_ERROR_BUFFER_TOO_SMALL;
	if (len > 0 && val != NULL)
		memcpy(buf + *pos, val, len);
	*pos += len;
	return SC_SUCCESS;
}

static int
cie_tlv_find_rec(const u8 *buf, size_t len, unsigned int tag,
		int depth, struct cie_tlv *out)
{
	const u8 *p = buf, *end = buf + len;

	if (depth > 8)
		return 0;
	while (p < end) {
		struct cie_tlv t;
		if (cie_tlv_next(&p, end, &t) != SC_SUCCESS)
			return 0;
		if (t.tag == tag) {
			*out = t;
			return 1;
		}
		if (t.constructed && cie_tlv_find_rec(t.val, t.len, tag,
						     depth + 1, out))
			return 1;
	}
	return 0;
}

static int
cie_tlv_find(const u8 *buf, size_t len, unsigned int tag,
		struct cie_tlv *out)
{
	return cie_tlv_find_rec(buf, len, tag, 0, out);
}

/* PKCS#1 RSAPublicKey components are positive ASN.1 INTEGERs. */
static int
cie_rsa_integer(const u8 **p, const u8 *end, const u8 **value, size_t *len)
{
	struct cie_tlv t;

	if (cie_tlv_next(p, end, &t) != SC_SUCCESS || t.tag != 0x02 ||
			!t.len || (t.val[0] & 0x80))
		return SC_ERROR_INVALID_DATA;
	if (!t.val[0]) {
		if (t.len < 2 || !(t.val[1] & 0x80))
			return SC_ERROR_INVALID_DATA;
		t.val++;
		t.len--;
	}
	*value = t.val;
	*len = t.len;
	return SC_SUCCESS;
}

static int
cie_check_rsa_key(const u8 *mod, size_t modlen, const u8 *exp, size_t explen)
{
	if (modlen < 128 || modlen > CIE_MAX_RSA_BYTES ||
			(modlen == 128 && !(mod[0] & 0x80)) || !(mod[modlen - 1] & 1) ||
			!explen || explen > modlen || !(exp[explen - 1] & 1) ||
			(explen == 1 && exp[0] <= 1) ||
			(explen == modlen && memcmp(exp, mod, modlen) >= 0))
		return SC_ERROR_INVALID_DATA;
	return SC_SUCCESS;
}

static int
cie_parse_rsa_pubkey(const u8 *der, size_t derlen,
		const u8 **mod, size_t *modlen, const u8 **exp, size_t *explen)
{
	const u8 *p = der, *end = der + derlen;
	struct cie_tlv t;

	if (cie_tlv_next(&p, end, &t) != SC_SUCCESS || t.tag != 0x30)
		return SC_ERROR_INVALID_DATA;
	p = t.val;
	end = t.val + t.len;
	if (cie_rsa_integer(&p, end, mod, modlen) != SC_SUCCESS ||
			cie_rsa_integer(&p, end, exp, explen) != SC_SUCCESS || p != end)
		return SC_ERROR_INVALID_DATA;
	return cie_check_rsa_key(*mod, *modlen, *exp, *explen);
}

/*
 * Send one APDU, collecting GET RESPONSE data.  No secure messaging is
 * applied here: callers pass the already protected APDU fields.
 */
static int
cie_tx(sc_card_t *card, u8 cla, u8 ins, u8 p1, u8 p2,
		const u8 *data, size_t datalen, size_t le,
		u8 *resp, size_t rescap, size_t *resplen, unsigned int *sw)
{
	struct sc_apdu apdu;
	int rv;

	/*
	 * Build the APDU explicitly.  sc_format_apdu_ex() would select an
	 * extended case whenever resplen exceeds 256, which is common for our
	 * response buffers but not something the CIE card accepts.
	 */
	memset(&apdu, 0, sizeof(apdu));
	apdu.cla = cla;
	apdu.ins = ins;
	apdu.p1 = p1;
	apdu.p2 = p2;
	apdu.lc = datalen;
	apdu.data = data;
	apdu.datalen = datalen;
	apdu.resp = resp;
	apdu.resplen = rescap;
	apdu.le = le;
	if (datalen > 0)
		apdu.cse = rescap > 0 ? SC_APDU_CASE_4_SHORT : SC_APDU_CASE_3_SHORT;
	else
		apdu.cse = resp != NULL ? SC_APDU_CASE_2_SHORT : SC_APDU_CASE_1;
	apdu.flags |= SC_APDU_FLAGS_NO_GET_RESP | SC_APDU_FLAGS_NO_RETRY_WL;
	rv = sc_transmit_apdu(card, &apdu);
	if (rv < 0)
		return rv;
	if (resplen != NULL)
		*resplen = apdu.resplen;
	*sw = ((unsigned int)apdu.sw1 << 8) | apdu.sw2;
	return SC_SUCCESS;
}

static int
cie_tx_full(sc_card_t *card, u8 cla, u8 ins, u8 p1, u8 p2,
		const u8 *data, size_t datalen, size_t le,
		u8 *resp, size_t rescap, size_t *resplen, unsigned int *sw,
		int sm)
{
	size_t used = 0, got = 0;
	unsigned int lsw = 0;
	int rv, rounds;

	/* Plain commands can exceed the short APDU data limit; ISO 7816-4
	 * command chaining uses the 0x10 bit of CLA.  Secure-messaging
	 * commands are chunked before wrapping instead. */
	if (!sm && datalen > 255) {
		size_t off = 0;

		while (off < datalen) {
			size_t n = datalen - off;
			int last;

			if (n > 255)
				n = 255;
			last = (off + n == datalen);
			rv = cie_tx_full(card,
					last ? cla : (u8)(cla | 0x10),
					ins, p1, p2, data + off, n,
					last ? le : 0,
					last ? resp : NULL,
					last ? rescap : 0,
					last ? resplen : NULL, sw, 0);
			if (rv != SC_SUCCESS)
				return rv;
			if (!last && *sw != 0x9000)
				return SC_SUCCESS;
			off += n;
		}
		return SC_SUCCESS;
	}

	rv = cie_tx(card, cla, ins, p1, p2, data, datalen, le, resp, rescap,
			&got, &lsw);
	if (rv < 0)
		return rv;
	used = got;

	/* Only retry plain reads. A protected command binds Le and SSC. */
	if (!sm && (ins == 0xB0 || ins == 0xCB) && (lsw >> 8) == 0x6C) {
		le = (lsw & 0xFF) ? (lsw & 0xFF) : 256;
		if (le > rescap)
			return SC_ERROR_BUFFER_TOO_SMALL;
		rv = cie_tx(card, cla, ins, p1, p2, data, datalen, le, resp,
				rescap, &got, &lsw);
		if (rv < 0)
			return rv;
		used = got;
	}

	for (rounds = 0; (lsw >> 8) == 0x61; rounds++) {
		u8 grcla;
		size_t ln, avail;

		if (rounds >= 32 || resp == NULL)
			return SC_ERROR_INVALID_DATA;
		ln = (lsw & 0xFF) ? (lsw & 0xFF) : 256;
		grcla = (lsw & 0xFF) ? 0x00 : (sm ? 0x0C : 0x00);
		avail = rescap - used;
		if (avail == 0)
			return SC_ERROR_BUFFER_TOO_SMALL;
		if (ln > avail)
			ln = avail;
		rv = cie_tx(card, grcla, 0xC0, 0x00, 0x00, NULL, 0, ln,
				resp + used, avail, &got, &lsw);
		if (rv < 0)
			return rv;
		if (got == 0 && (lsw >> 8) == 0x61)
			return SC_ERROR_INVALID_DATA;
		used += got;
	}
	*sw = lsw;
	if (resplen != NULL)
		*resplen = used;
	return SC_SUCCESS;
}

static int
cie_check_sw(sc_card_t *card, unsigned int sw)
{
	if (sw == 0x9000)
		return SC_SUCCESS;
	if (sw == 0x6B00)
		return SC_ERROR_FILE_END_REACHED;
	return sc_check_sw(card, sw >> 8, sw & 0xFF);
}

static int
cie_read_ef_plain(sc_card_t *card, unsigned int fid,
		u8 *buf, size_t cap, size_t *outlen)
{
	u8 fbuf[2], tmp[256], scratch[256];
	size_t total = 0, got = 0;
	unsigned int sw = 0;
	int rv;

	fbuf[0] = (u8)(fid >> 8);
	fbuf[1] = (u8)(fid & 0xFF);
	rv = cie_tx_full(card, 0x00, 0xA4, 0x02, 0x04, fbuf, 2, 0,
			scratch, sizeof(scratch), &got, &sw, 0);
	if (rv < 0)
		return rv;
	if (sw != 0x9000)
		return cie_check_sw(card, sw);

	for (;;) {
		size_t remaining, le;

		/* Probe for EOF even when the last block exactly filled buf. */
		if (total > 0x7FFF)
			return SC_ERROR_OFFSET_TOO_LARGE;
		remaining = cap - total;
		le = remaining ? MIN(remaining, 128) : 1;
		rv = cie_tx_full(card, 0x00, 0xB0, (u8)(total >> 8),
				(u8)(total & 0xFF), NULL, 0, le, tmp,
				sizeof(tmp), &got, &sw, 0);
		if (rv < 0)
			return rv;
		if (sw == 0x6B00)
			break;
		if (sw != 0x9000 && sw != 0x6282)
			return cie_check_sw(card, sw);
		/* A card can return more than Le. */
		if (got > remaining)
			return SC_ERROR_BUFFER_TOO_SMALL;
		if (got > 0) {
			memcpy(buf + total, tmp, got);
			total += got;
		}
		if (sw == 0x6282)
			break;
		if (got == 0)
			return SC_ERROR_INVALID_DATA;
	}
	*outlen = total;
	return total ? SC_SUCCESS : SC_ERROR_INVALID_DATA;
}

static int
cie_select_aid(sc_card_t *card, const u8 *aid, size_t aidlen)
{
	u8 scratch[256];
	size_t got = 0;
	unsigned int sw = 0;
	int rv;

	rv = cie_tx_full(card, 0x00, 0xA4, 0x04, 0x0C, aid, aidlen, 0,
			scratch, sizeof(scratch), &got, &sw, 0);
	if (rv < 0)
		return rv;
	return cie_check_sw(card, sw);
}

static int
cie_select_mf(sc_card_t *card)
{
	u8 scratch[256];
	size_t got = 0;
	unsigned int sw = 0;
	int rv;

	rv = cie_tx_full(card, 0x00, 0xA4, 0x00, 0x00, NULL, 0, 0, scratch,
			sizeof(scratch), &got, &sw, 0);
	if (rv < 0)
		return rv;
	return cie_check_sw(card, sw);
}

/*
 * The Gemalto and STMicro generations start from the IAS applet, the NXP and
 * ITJ4 ones from the MF.  Try the expected entry point, then the other one.
 */
static int
cie_select_mgmt(sc_card_t *card, int family)
{
	int rv;

	if (family == CIE_FAMILY_GEMALTO || family == CIE_FAMILY_STM) {
		rv = cie_select_aid(card, cie_ias_aid, sizeof(cie_ias_aid));
		if (rv == SC_SUCCESS)
			return rv;
		return cie_select_mf(card);
	}
	/* NXP, Actalis and Bit4id start from the master file. */
	rv = cie_select_mf(card);
	if (rv == SC_SUCCESS)
		return rv;
	return cie_select_aid(card, cie_ias_aid, sizeof(cie_ias_aid));
}

static int
cie_get_data_plain(sc_card_t *card, const u8 *req, size_t reqlen,
		u8 *out, size_t cap, size_t *outlen)
{
	unsigned int sw = 0;
	size_t got = 0;
	int rv;

	rv = cie_tx_full(card, 0x00, 0xCB, 0x3F, 0xFF, req, reqlen, 256, out,
			cap, &got, &sw, 0);
	if (rv < 0)
		return rv;
	if (sw != 0x9000)
		return cie_check_sw(card, sw);
	*outlen = got;
	return rv;
}

static int
cie_sm_decode(sc_card_t *card, const u8 *raw, size_t rawlen,
		u8 *out, size_t outcap, size_t *outlen, unsigned int *sw)
{
	struct cie_priv *priv = DRVDATA(card);
	u8 macin[2 * CIE_MAX_DO];
	size_t maclen = 0;
	u8 mac[8], cmac[8];
	size_t mac_len = 0;
	u8 enc[CIE_MAX_DO];
	size_t enclen = 0;
	u8 plain[CIE_MAX_DO];
	size_t plainlen = 0;
	unsigned int local_sw = 0;
	const u8 *p = raw, *end = raw + rawlen;
	int have_sw = 0, have_mac = 0, have_data = 0, encrypted = 0;
	int rv;

	if (outlen != NULL)
		*outlen = 0;
	if (rawlen == 0)
		return SC_ERROR_SM;
	if (rawlen > sizeof(macin))
		return SC_ERROR_BUFFER_TOO_SMALL;
	if (cie_increment_ssc(priv->ssc) != SC_SUCCESS) {
		cie_invalidate_session(priv);
		return SC_ERROR_INTERNAL;
	}

	memcpy(macin, priv->ssc, 8);
	maclen = 8;

	while (p < end) {
		const u8 *start = p;
		struct cie_tlv t;
		size_t tl;

		rv = cie_tlv_next(&p, end, &t);
		if (rv != SC_SUCCESS) {
			rv = SC_ERROR_INVALID_DATA;
			goto fail;
		}
		tl = (size_t)(p - start);
		if (t.tag == 0x8E) {
			/* The MAC covers everything before it and must be last. */
			if (t.len != 8 || p != end) {
				rv = SC_ERROR_INVALID_DATA;
				goto fail;
			}
			memcpy(mac, t.val, 8);
			mac_len = 8;
			have_mac = 1;
			continue;
		}
		if (maclen + tl > sizeof(macin)) {
			rv = SC_ERROR_BUFFER_TOO_SMALL;
			goto fail;
		}
		memcpy(macin + maclen, start, tl);
		maclen += tl;

		if (t.tag == 0x99) {
			if (t.len != 2 || have_sw) {
				rv = SC_ERROR_INVALID_DATA;
				goto fail;
			}
			local_sw = ((unsigned int)t.val[0] << 8) | t.val[1];
			have_sw = 1;
		} else if (t.tag == 0x87) {
			if (have_data || t.len < 2 || t.val[0] != 0x01 ||
					t.len - 1 > sizeof(enc)) {
				rv = SC_ERROR_INVALID_DATA;
				goto fail;
			}
			enclen = t.len - 1;
			memcpy(enc, t.val + 1, enclen);
			have_data = 1;
			encrypted = 1;
		} else if (t.tag == 0x85) {
			if (have_data || t.len == 0 ||
					t.len > sizeof(enc)) {
				rv = SC_ERROR_INVALID_DATA;
				goto fail;
			}
			enclen = t.len;
			memcpy(enc, t.val, enclen);
			have_data = 1;
			encrypted = 1;
		} else if (t.tag == 0x81) {
			if (have_data || t.len > sizeof(plain)) {
				rv = SC_ERROR_INVALID_DATA;
				goto fail;
			}
			if (t.len > 0)
				memcpy(plain, t.val, t.len);
			plainlen = t.len;
			have_data = 1;
		} else {
			rv = SC_ERROR_INVALID_DATA;
			goto fail;
		}
	}

	if (!have_sw || !have_mac) {
		rv = SC_ERROR_SM;
		goto fail;
	}
	if (cie_iso_pad(macin, &maclen, sizeof(macin)) != SC_SUCCESS) {
		rv = SC_ERROR_BUFFER_TOO_SMALL;
		goto fail;
	}
	rv = cie_mac(card->ctx, priv->mac_key, macin, maclen, cmac);
	if (rv != SC_SUCCESS)
		goto fail;
	if (CRYPTO_memcmp(cmac, mac, mac_len) != 0) {
		sc_log(card->ctx, "CIE: invalid secure messaging MAC");
		rv = SC_ERROR_SM;
		goto fail;
	}

	if (encrypted) {
		size_t unpadded = 0;

		if (enclen == 0 || enclen % 8 != 0) {
			rv = SC_ERROR_INVALID_DATA;
			goto fail;
		}
		rv = cie_3des_cbc(card->ctx, priv->enc_key, enc, enclen, plain, 0);
		if (rv != SC_SUCCESS)
			goto fail;
		rv = cie_iso_unpad(plain, enclen, &unpadded);
		if (rv != SC_SUCCESS)
			goto fail;
		plainlen = unpadded;
	}
	if (out != NULL) {
		if (plainlen > outcap) {
			rv = SC_ERROR_BUFFER_TOO_SMALL;
			goto fail;
		}
		if (plainlen > 0)
			memcpy(out, plain, plainlen);
	}
	if (outlen != NULL)
		*outlen = plainlen;
	*sw = local_sw;
	rv = SC_SUCCESS;

fail:
	sc_mem_clear(plain, sizeof(plain));
	sc_mem_clear(enc, sizeof(enc));
	sc_mem_clear(macin, sizeof(macin));
	return rv;
}

static int
cie_sm_send_one(sc_card_t *card, u8 cla, u8 ins, u8 p1, u8 p2,
		const u8 *data, size_t datalen, int le,
		u8 *out, size_t outcap, size_t *outlen, unsigned int *sw)
{
	struct cie_priv *priv = DRVDATA(card);
	u8 hdr[4], dob[CIE_MAX_DO], macin[2 * CIE_MAX_DO];
	u8 padded[CIE_MAX_DO], ct[CIE_MAX_DO], tmp[1 + CIE_MAX_DO];
	u8 mac[8];
	u8 raw[CIE_BUF_SIZE];
	size_t doblen = 0, maclen = 0, plen, rawlen = 0;
	int rv = SC_ERROR_INTERNAL;

	if (!priv->sm_ready)
		return SC_ERROR_SM_NOT_INITIALIZED;
	if (outlen != NULL)
		*outlen = 0;

	if (cie_increment_ssc(priv->ssc) != SC_SUCCESS) {
		cie_invalidate_session(priv);
		return SC_ERROR_INTERNAL;
	}

	hdr[0] = cla | 0x0C;
	hdr[1] = ins;
	hdr[2] = p1;
	hdr[3] = p2;

	memcpy(macin, priv->ssc, 8);
	maclen = 8;
	memcpy(macin + maclen, hdr, 4);
	maclen += 4;
	rv = cie_iso_pad(macin, &maclen, sizeof(macin));
	if (rv != SC_SUCCESS)
		goto done;

	if (datalen > 0) {
		if (datalen + 8 > sizeof(padded)) {
			rv = SC_ERROR_BUFFER_TOO_SMALL;
			goto done;
		}
		memcpy(padded, data, datalen);
		plen = datalen;
		rv = cie_iso_pad(padded, &plen, sizeof(padded));
		if (rv != SC_SUCCESS)
			goto done;
		rv = cie_3des_cbc(card->ctx, priv->enc_key, padded, plen, ct, 1);
		if (rv != SC_SUCCESS)
			goto done;
		tmp[0] = 0x01;
		memcpy(tmp + 1, ct, plen);
		rv = cie_tlv_put(dob, &doblen, sizeof(dob), 0x87, tmp, plen + 1);
		if (rv != SC_SUCCESS)
			goto done;
	}
	if (le >= 0) {
		u8 l = (u8)le;
		rv = cie_tlv_put(dob, &doblen, sizeof(dob), 0x97, &l, 1);
		if (rv != SC_SUCCESS)
			goto done;
	}
	if (maclen + doblen > sizeof(macin)) {
		rv = SC_ERROR_BUFFER_TOO_SMALL;
		goto done;
	}
	memcpy(macin + maclen, dob, doblen);
	maclen += doblen;
	rv = cie_iso_pad(macin, &maclen, sizeof(macin));
	if (rv != SC_SUCCESS) {
		rv = SC_ERROR_BUFFER_TOO_SMALL;
		goto done;
	}
	rv = cie_mac(card->ctx, priv->mac_key, macin, maclen, mac);
	if (rv != SC_SUCCESS)
		goto done;
	rv = cie_tlv_put(dob, &doblen, sizeof(dob), 0x8E, mac, 8);
	if (rv != SC_SUCCESS)
		goto done;

	rv = cie_tx_full(card, (u8)(cla | 0x0C), ins, p1, p2, dob, doblen,
			256, raw, sizeof(raw), &rawlen, sw, 1);
	if (rv != SC_SUCCESS)
		goto done;
	/* A bare status gives no evidence of the response SSC. Preserve
	 * application errors (including EOF), but never replay the APDU. */
	if (rawlen == 0 || (*sw != 0x9000 && *sw != 0x6B00 && *sw != 0x6282)) {
		cie_invalidate_session(priv);
		rv = *sw == 0x9000 ? SC_ERROR_SM : SC_SUCCESS;
		goto done;
	}
	rv = cie_sm_decode(card, raw, rawlen, out, outcap, outlen, sw);

done:
	sc_mem_clear(padded, sizeof(padded));
	sc_mem_clear(ct, sizeof(ct));
	sc_mem_clear(tmp, sizeof(tmp));
	sc_mem_clear(dob, sizeof(dob));
	sc_mem_clear(macin, sizeof(macin));
	sc_mem_clear(raw, sizeof(raw));
	if (rv != SC_SUCCESS && priv->sm_ready)
		cie_invalidate_session(priv);
	return rv;
}

static int
cie_sm_send(sc_card_t *card, u8 cla, u8 ins, u8 p1, u8 p2,
		const u8 *data, size_t datalen, int le,
		u8 *out, size_t outcap, size_t *outlen, unsigned int *sw)
{
	size_t off = 0;
	int rv;

	*sw = 0x9000;
	if (outlen != NULL)
		*outlen = 0;
	if (datalen == 0)
		return cie_sm_send_one(card, cla, ins, p1, p2, NULL, 0, le,
				out, outcap, outlen, sw);
	while (off < datalen) {
		size_t n = datalen - off;
		int last;

		/* IAS::SendAPDU_SM leaves room for padding and SM objects in a short APDU. */
		if (n > 0xE7)
			n = 0xE7;
		last = (off + n == datalen);
		rv = cie_sm_send_one(card, last ? cla : (u8)(cla | 0x10),
				ins, p1, p2, data + off, n, last ? le : -1,
				last ? out : NULL, last ? outcap : 0,
				last ? outlen : NULL, sw);
		if (rv != SC_SUCCESS)
			return rv;
		if (!last && *sw != 0x9000)
			return SC_SUCCESS;
		off += n;
	}
	return SC_SUCCESS;
}

/*
 * See also validateDhParams and validateDhPublicKey in OpenCIE-PKCS11
 * (M0Rf30/opencie-pkcs11, shared/src/csp/ias.cpp) for the group checks.
 */
static int
cie_validate_dh_param(const struct cie_priv *priv)
{
	BN_CTX *bnctx = NULL;
	BIGNUM *p = NULL, *g = NULL, *q = NULL, *pm1 = NULL;
	int rv = SC_ERROR_INVALID_DATA;

	if (priv->dh_p_len < 64 || priv->dh_p_len > CIE_MAX_RSA_BYTES)
		return SC_ERROR_INVALID_DATA;
	if (priv->dh_g_len == 0 || priv->dh_g_len > CIE_MAX_RSA_BYTES)
		return SC_ERROR_INVALID_DATA;
	if (priv->dh_q_len == 0 || priv->dh_q_len > CIE_MAX_RSA_BYTES)
		return SC_ERROR_INVALID_DATA;

	bnctx = BN_CTX_new();
	p = BN_bin2bn(priv->dh_p, (int)priv->dh_p_len, NULL);
	g = BN_bin2bn(priv->dh_g, (int)priv->dh_g_len, NULL);
	q = BN_bin2bn(priv->dh_q, (int)priv->dh_q_len, NULL);
	pm1 = BN_new();
	if (!bnctx || !p || !g || !q || !pm1) {
		rv = SC_ERROR_OUT_OF_MEMORY;
		goto done;
	}
	if (BN_num_bits(p) < 2048 || BN_num_bits(p) > CIE_MAX_RSA_BYTES * 8)
		goto done;
	if (!BN_is_odd(p))
		goto done;
	if (!BN_sub(pm1, p, BN_value_one()))
		goto done;
	if (BN_cmp(g, BN_value_one()) <= 0 || BN_cmp(g, pm1) >= 0)
		goto done;
	/* The IAS subgroup order q divides p-1. Reuse pm1 as scratch
	 * after checking the generator range. */
	if (!BN_is_odd(q) || BN_num_bits(q) < 160 || BN_cmp(q, pm1) >= 0 ||
			!BN_mod(pm1, pm1, q, bnctx) || !BN_is_zero(pm1) ||
			!BN_mod_exp(pm1, g, q, p, bnctx) || !BN_is_one(pm1))
		goto done;
	rv = SC_SUCCESS;

done:
	BN_free(p);
	BN_free(g);
	BN_free(q);
	BN_free(pm1);
	BN_CTX_free(bnctx);
	return rv;
}

static int
cie_dh_value_ok(const struct cie_priv *priv, const u8 *val, size_t vlen, int public_value)
{
	BN_CTX *bnctx = NULL;
	BIGNUM *p = NULL, *v = NULL, *pm1 = NULL, *q = NULL;
	int ok = 0;

	bnctx = BN_CTX_new();
	p = BN_bin2bn(priv->dh_p, (int)priv->dh_p_len, NULL);
	v = BN_bin2bn(val, (int)vlen, NULL);
	pm1 = BN_new();
	if (!bnctx || !p || !v || !pm1)
		goto done;
	if (!BN_sub(pm1, p, BN_value_one()))
		goto done;
	if (BN_cmp(v, BN_value_one()) <= 0 || BN_cmp(v, pm1) >= 0)
		goto done;
	if (public_value) {
		q = BN_bin2bn(priv->dh_q, (int)priv->dh_q_len, NULL);
		if (!q || !BN_mod_exp(pm1, v, q, p, bnctx) || !BN_is_one(pm1))
			goto done;
	}
	ok = 1;

done:
	BN_free(p);
	BN_clear_free(v);
	BN_free(q);
	BN_free(pm1);
	BN_CTX_free(bnctx);
	return ok ? SC_SUCCESS : SC_ERROR_INVALID_DATA;
}

static int
cie_copy_tag(const u8 *buf, size_t len, unsigned int tag,
		u8 *out, size_t cap, size_t *outlen)
{
	struct cie_tlv t;

	if (!cie_tlv_find(buf, len, tag, &t) || t.len == 0 || t.len > cap)
		return SC_ERROR_INVALID_DATA;
	memcpy(out, t.val, t.len);
	*outlen = t.len;
	return SC_SUCCESS;
}

static int
cie_init_dh_param(sc_card_t *card, struct cie_priv *priv)
{
	const u8 req_gemalto[] = {0x4D, 0x08, 0x70, 0x06, 0xBF, 0xA1, 0x01,
			0x02, 0xA3, 0x80};
	u8 req[12] = {0x4D, 0x0A, 0x70, 0x08, 0xBF, 0xA1, 0x01, 0x04,
			0xA3, 0x02, 0x97, 0x00};
	u8 resp[CIE_BUF_SIZE];
	size_t resplen = 0;
	int rv;

	/* Bit4id uses the same three-step GET DATA as NXP, STM and Actalis. */
	if (priv->family == CIE_FAMILY_GEMALTO) {
		rv = cie_get_data_plain(card, req_gemalto, sizeof(req_gemalto),
				resp, sizeof(resp), &resplen);
		if (rv == SC_SUCCESS &&
				cie_copy_tag(resp, resplen, 0x97, priv->dh_g,
						sizeof(priv->dh_g), &priv->dh_g_len) == SC_SUCCESS &&
				cie_copy_tag(resp, resplen, 0x98, priv->dh_p,
						sizeof(priv->dh_p), &priv->dh_p_len) == SC_SUCCESS &&
				cie_copy_tag(resp, resplen, 0x99, priv->dh_q,
						sizeof(priv->dh_q), &priv->dh_q_len) == SC_SUCCESS) {
			rv = cie_validate_dh_param(priv);
			if (rv == SC_SUCCESS)
				return rv;
		}
	}

	rv = cie_get_data_plain(card, req, sizeof(req), resp,
			sizeof(resp), &resplen);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_copy_tag(resp, resplen, 0x97, priv->dh_g,
			sizeof(priv->dh_g), &priv->dh_g_len);
	if (rv != SC_SUCCESS)
		return rv;

	req[10] = 0x98;
	rv = cie_get_data_plain(card, req, sizeof(req), resp,
			sizeof(resp), &resplen);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_copy_tag(resp, resplen, 0x98, priv->dh_p,
			sizeof(priv->dh_p), &priv->dh_p_len);
	if (rv != SC_SUCCESS)
		return rv;

	req[10] = 0x99;
	rv = cie_get_data_plain(card, req, sizeof(req), resp,
			sizeof(resp), &resplen);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_copy_tag(resp, resplen, 0x99, priv->dh_q,
			sizeof(priv->dh_q), &priv->dh_q_len);
	if (rv != SC_SUCCESS)
		return rv;
	return cie_validate_dh_param(priv);
}

static int
cie_init_ext_auth(sc_card_t *card, struct cie_priv *priv)
{
	const u8 req[] = {0x4D, 0x09, 0x70, 0x07, 0xBF, 0xA0, 0x04, 0x03,
			0x7F, 0x49, 0x80};
	u8 resp[CIE_BUF_SIZE];
	size_t resplen = 0;
	int rv;

	rv = cie_get_data_plain(card, req, sizeof(req), resp, sizeof(resp),
			&resplen);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_copy_tag(resp, resplen, 0x81, priv->ext_mod,
			sizeof(priv->ext_mod), &priv->ext_mod_len);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_copy_tag(resp, resplen, 0x82, priv->ext_exp,
			sizeof(priv->ext_exp), &priv->ext_exp_len);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_copy_tag(resp, resplen, 0x5F20, priv->ext_chr,
			sizeof(priv->ext_chr), &priv->ext_chr_len);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_copy_tag(resp, resplen, 0x5F4C, priv->ext_cha,
			sizeof(priv->ext_cha), &priv->ext_cha_len);
	if (rv != SC_SUCCESS)
		return rv;
	if (priv->ext_chr_len < 4 || priv->ext_cha_len < 6 ||
			priv->ext_mod_len != sizeof(cie_ext_auth_priv_exp) ||
			!(priv->ext_mod[0] & 0x80))
		return SC_ERROR_INVALID_DATA;
	return cie_check_rsa_key(priv->ext_mod, priv->ext_mod_len,
			priv->ext_exp, priv->ext_exp_len);
}

static int
cie_dh_exchange(sc_card_t *card, struct cie_priv *priv)
{
	BIGNUM *q = NULL, *x = NULL;
	u8 priv_exp[CIE_MAX_RSA_BYTES];
	u8 secret[CIE_MAX_RSA_BYTES];
	size_t priv_exp_len = 0, secret_len = 0;
	u8 mse[CIE_MAX_RSA_BYTES + 32];
	size_t mselen = 0;
	u8 resp[CIE_BUF_SIZE];
	size_t resplen = 0, got = 0;
	unsigned int sw = 0;
	u8 hash_in[CIE_MAX_RSA_BYTES + 4];
	u8 seed[32];
	int rv, i;

	q = BN_bin2bn(priv->dh_q, (int)priv->dh_q_len, NULL);
	x = BN_new();
	if (!q || !x) {
		rv = SC_ERROR_OUT_OF_MEMORY;
		goto done;
	}
	if (BN_cmp(q, BN_value_one()) <= 0) {
		rv = SC_ERROR_INVALID_DATA;
		goto done;
	}
	do {
		if (BN_rand_range(x, q) != 1) {
			rv = SC_ERROR_SM_RAND_FAILED;
			goto done;
		}
	} while (!BN_is_odd(x)); /* Preserve IAS middleware parity without rounding. */
	if (BN_bn2binpad(x, priv_exp, (int)priv->dh_q_len) !=
			(int)priv->dh_q_len) {
		rv = SC_ERROR_INTERNAL;
		goto done;
	}
	priv_exp_len = priv->dh_q_len;

	priv->dh_pub_len = sizeof(priv->dh_pub);
	rv = cie_mod_exp(priv->dh_p, priv->dh_p_len, priv_exp, priv_exp_len,
			priv->dh_g, priv->dh_g_len, priv->dh_pub,
			&priv->dh_pub_len);
	if (rv != SC_SUCCESS)
		goto done;

	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x80,
			(const u8 *)"\x9B", 1);
	if (rv != SC_SUCCESS)
		goto done;
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x83,
			(const u8 *)"\x81", 1);
	if (rv != SC_SUCCESS)
		goto done;
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x91, priv->dh_pub,
			priv->dh_pub_len);
	if (rv != SC_SUCCESS)
		goto done;
	rv = cie_tx_full(card, 0x00, 0x22, 0x41, 0xA6, mse, mselen, 0,
			NULL, 0, &got, &sw, 0);
	if (rv != SC_SUCCESS)
		goto done;
	if (sw != 0x9000) {
		rv = cie_check_sw(card, sw);
		goto done;
	}

	rv = cie_get_data_plain(card, (const u8 *)"\x4D\x04\xA6\x02\x91\x00",
			6, resp, sizeof(resp), &resplen);
	if (rv != SC_SUCCESS)
		goto done;
	rv = cie_copy_tag(resp, resplen, 0x91, priv->dh_icc_pub,
			sizeof(priv->dh_icc_pub), &priv->dh_icc_pub_len);
	if (rv != SC_SUCCESS)
		goto done;
	rv = cie_dh_value_ok(priv, priv->dh_icc_pub, priv->dh_icc_pub_len, 1);
	if (rv != SC_SUCCESS)
		goto done;

	secret_len = sizeof(secret);
	rv = cie_mod_exp(priv->dh_p, priv->dh_p_len, priv_exp, priv_exp_len,
			priv->dh_icc_pub, priv->dh_icc_pub_len, secret,
			&secret_len);
	if (rv != SC_SUCCESS)
		goto done;
	rv = cie_dh_value_ok(priv, secret, secret_len, 0);
	if (rv != SC_SUCCESS)
		goto done;

	/* Section 6.10.2 and IAS::DHKeyExchange. The four-byte counters
	 * distinguish the encryption and MAC keys. DAPP starts with SSC = 1. */
	memcpy(hash_in, secret, secret_len);
	hash_in[secret_len] = 0x00;
	hash_in[secret_len + 1] = 0x00;
	hash_in[secret_len + 2] = 0x00;
	hash_in[secret_len + 3] = 0x01;
	rv = cie_sha256(card->ctx, hash_in, secret_len + 4, seed);
	if (rv != SC_SUCCESS)
		goto done;
	memcpy(priv->enc_key, seed, 16);
	hash_in[secret_len + 3] = 0x02;
	rv = cie_sha256(card->ctx, hash_in, secret_len + 4, seed);
	if (rv != SC_SUCCESS)
		goto done;
	memcpy(priv->mac_key, seed, 16);
	for (i = 0; i < 8; i++)
		priv->ssc[i] = 0;
	priv->ssc[7] = 1;
	priv->sm_ready = 1;
	rv = SC_SUCCESS;

done:
	BN_free(q);
	BN_clear_free(x);
	sc_mem_clear(priv_exp, sizeof(priv_exp));
	sc_mem_clear(secret, sizeof(secret));
	sc_mem_clear(seed, sizeof(seed));
	sc_mem_clear(hash_in, sizeof(hash_in));
	return rv;
}

/* Sections 6.10.3 and 6.10.4 bind both DH public values to the challenges. */
static int
cie_dapp(sc_card_t *card, struct cie_priv *priv)
{
	u8 ec[CIE_BUF_SIZE], inner[CIE_BUF_SIZE], cert[CIE_BUF_SIZE];
	u8 term_chr[12], term_cha[7];
	size_t eclen = 0, innerlen = 0, certlen = 0, cut;
	u8 digest[32];
	u8 tosign[CIE_MAX_RSA_BYTES];
	size_t tosignlen = 0;
	u8 certsig[CIE_MAX_RSA_BYTES];
	size_t certsiglen = sizeof(certsig);
	u8 mse[32];
	size_t mselen;
	u8 challenge[8];
	size_t got = 0;
	u8 prnd[CIE_MAX_RSA_BYTES];
	u8 hash_in[4096], hash[32];
	size_t hilen = 0, ext_pad, card_pad;
	u8 sign[CIE_MAX_RSA_BYTES];
	size_t signlen = sizeof(sign);
	u8 chresp[CIE_MAX_RSA_BYTES + 16];
	size_t chresplen = 0;
	u8 rndifd[8];
	u8 resp[CIE_BUF_SIZE];
	size_t resplen = 0;
	u8 dec[CIE_MAX_RSA_BYTES];
	size_t declen = sizeof(dec);
	unsigned int sw = 0;
	int rv;

	if (priv->dapp_mod_len < 64 || priv->dapp_exp_len == 0 ||
			priv->ext_mod_len < 64)
		return SC_ERROR_INVALID_DATA;
	ext_pad = sizeof(cie_dapp_module) - 34;
	card_pad = priv->dapp_mod_len - 34;
	cut = priv->ext_mod_len - 34;
	if (ext_pad == 0 || card_pad == 0 ||
			ext_pad + 34 > sizeof(tosign) ||
			cut == 0 || cut >= sizeof(ec))
		return SC_ERROR_INVALID_DATA;

	/* Terminal CHR (4 zero bytes + SN.IFD) and CHA (card AID + role). */
	memset(term_chr, 0, 4);
	memcpy(term_chr + 4, cie_sn_ifd, sizeof(cie_sn_ifd));
	memcpy(term_cha, priv->ext_cha, 6);
	term_cha[6] = 0x01;

	/* CVC-like terminal certificate sent with the external authenticate. */
	ec[eclen++] = 0x8A;
	memcpy(ec + eclen, priv->ext_chr + 4, priv->ext_chr_len - 4);
	eclen += priv->ext_chr_len - 4;
	memcpy(ec + eclen, term_chr, sizeof(term_chr));
	eclen += sizeof(term_chr);
	memcpy(ec + eclen, term_cha, sizeof(term_cha));
	eclen += sizeof(term_cha);
	memcpy(ec + eclen, cie_dapp_oid, sizeof(cie_dapp_oid));
	eclen += sizeof(cie_dapp_oid);
	memcpy(ec + eclen, cie_dapp_module, sizeof(cie_dapp_module));
	eclen += sizeof(cie_dapp_module);
	memcpy(ec + eclen, cie_term_pubexp, sizeof(cie_term_pubexp));
	eclen += sizeof(cie_term_pubexp);
	if (eclen <= cut)
		return SC_ERROR_INVALID_DATA;

	rv = cie_sha256(card->ctx, ec, eclen, digest);
	if (rv != SC_SUCCESS)
		return rv;
	tosign[tosignlen++] = 0x6A;
	memcpy(tosign + tosignlen, ec, cut);
	tosignlen += cut;
	memcpy(tosign + tosignlen, digest, sizeof(digest));
	tosignlen += sizeof(digest);
	tosign[tosignlen++] = 0xBC;

	rv = cie_mod_exp(priv->ext_mod, priv->ext_mod_len,
			cie_ext_auth_priv_exp, sizeof(cie_ext_auth_priv_exp),
			tosign, tosignlen, certsig, &certsiglen);
	if (rv != SC_SUCCESS)
		return rv;

	memset(inner, 0, sizeof(inner));
	innerlen = 0;
	rv = cie_tlv_put(inner, &innerlen, sizeof(inner), 0x5F37, certsig,
			certsiglen);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_tlv_put(inner, &innerlen, sizeof(inner), 0x5F38, ec + cut,
			eclen - cut);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_tlv_put(inner, &innerlen, sizeof(inner), 0x42,
			priv->ext_chr + 4, priv->ext_chr_len - 4);
	if (rv != SC_SUCCESS)
		return rv;
	certlen = 0;
	rv = cie_tlv_put(cert, &certlen, sizeof(cert), 0x7F21, inner,
			innerlen);
	if (rv != SC_SUCCESS)
		return rv;

	mselen = 0;
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x80,
			(const u8 *)"\x41", 1);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x83,
			(const u8 *)"\x84", 1);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_sm_send(card, 0x00, 0x22, 0x81, 0xB6, mse, mselen, 0,
			NULL, 0, NULL, &sw);
	if (rv != SC_SUCCESS)
		return rv;
	if (sw != 0x9000)
		return cie_check_sw(card, sw);

	rv = cie_sm_send(card, 0x00, 0x2A, 0x00, 0xAE, cert, certlen, -1,
			NULL, 0, NULL, &sw);
	if (rv != SC_SUCCESS)
		return rv;
	if (sw != 0x9000)
		return cie_check_sw(card, sw);

	mselen = 0;
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x83, term_chr,
			sizeof(term_chr));
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_sm_send(card, 0x00, 0x22, 0x81, 0xA4, mse, mselen, -1,
			NULL, 0, NULL, &sw);
	if (rv != SC_SUCCESS)
		return rv;
	if (sw != 0x9000)
		return cie_check_sw(card, sw);

	rv = cie_sm_send(card, 0x00, 0x84, 0x00, 0x00, NULL, 0, 8, challenge,
			sizeof(challenge), &got, &sw);
	if (rv != SC_SUCCESS)
		return rv;
	if (sw != 0x9000 || got != sizeof(challenge))
		return SC_ERROR_INVALID_DATA;

	if (RAND_bytes(prnd, (int)ext_pad) != 1 ||
			RAND_bytes(rndifd, sizeof(rndifd)) != 1) {
		rv = SC_ERROR_SM_RAND_FAILED;
		goto cleanup;
	}
	hilen = 0;
	memcpy(hash_in + hilen, prnd, ext_pad);
	hilen += ext_pad;
	memcpy(hash_in + hilen, priv->dh_pub, priv->dh_pub_len);
	hilen += priv->dh_pub_len;
	memcpy(hash_in + hilen, cie_sn_ifd, sizeof(cie_sn_ifd));
	hilen += sizeof(cie_sn_ifd);
	memcpy(hash_in + hilen, challenge, sizeof(challenge));
	hilen += sizeof(challenge);
	memcpy(hash_in + hilen, priv->dh_icc_pub, priv->dh_icc_pub_len);
	hilen += priv->dh_icc_pub_len;
	memcpy(hash_in + hilen, priv->dh_g, priv->dh_g_len);
	hilen += priv->dh_g_len;
	memcpy(hash_in + hilen, priv->dh_p, priv->dh_p_len);
	hilen += priv->dh_p_len;
	memcpy(hash_in + hilen, priv->dh_q, priv->dh_q_len);
	hilen += priv->dh_q_len;
	rv = cie_sha256(card->ctx, hash_in, hilen, hash);
	if (rv != SC_SUCCESS)
		goto cleanup;

	tosignlen = 0;
	tosign[tosignlen++] = 0x6A;
	memcpy(tosign + tosignlen, prnd, ext_pad);
	tosignlen += ext_pad;
	memcpy(tosign + tosignlen, hash, sizeof(hash));
	tosignlen += sizeof(hash);
	tosign[tosignlen++] = 0xBC;
	rv = cie_mod_exp(cie_dapp_module, sizeof(cie_dapp_module),
			cie_dapp_priv_exp, sizeof(cie_dapp_priv_exp),
			tosign, tosignlen, sign, &signlen);
	if (rv != SC_SUCCESS)
		goto cleanup;

	memcpy(chresp, cie_sn_ifd, sizeof(cie_sn_ifd));
	chresplen = sizeof(cie_sn_ifd);
	memcpy(chresp + chresplen, sign, signlen);
	chresplen += signlen;
	rv = cie_sm_send(card, 0x00, 0x82, 0x00, 0x00, chresp, chresplen,
			-1, NULL, 0, NULL, &sw);
	if (rv != SC_SUCCESS)
		goto cleanup;
	if (sw != 0x9000) {
		rv = cie_check_sw(card, sw);
		goto cleanup;
	}

	mselen = 0;
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x84,
			(const u8 *)"\x82", 1);
	if (rv != SC_SUCCESS)
		goto cleanup;
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x80,
			(const u8 *)"\x9B", 1);
	if (rv != SC_SUCCESS)
		goto cleanup;
	rv = cie_sm_send(card, 0x00, 0x22, 0x41, 0xA4, mse, mselen, -1,
			NULL, 0, NULL, &sw);
	if (rv != SC_SUCCESS)
		goto cleanup;
	if (sw != 0x9000) {
		rv = cie_check_sw(card, sw);
		goto cleanup;
	}

	rv = cie_sm_send(card, 0x00, 0x88, 0x00, 0x00, rndifd,
			sizeof(rndifd), -1, resp, sizeof(resp), &resplen, &sw);
	if (rv != SC_SUCCESS)
		goto cleanup;
	if (sw != 0x9000 || resplen != sizeof(cie_sn_ifd) +
							    priv->dapp_mod_len) {
		rv = SC_ERROR_INVALID_DATA;
		goto cleanup;
	}

	rv = cie_mod_exp(priv->dapp_mod, priv->dapp_mod_len, priv->dapp_exp,
			priv->dapp_exp_len, resp + sizeof(cie_sn_ifd),
			resplen - sizeof(cie_sn_ifd), dec, &declen);
	if (rv != SC_SUCCESS)
		goto cleanup;
	if (declen != card_pad + 34 || dec[0] != 0x6A ||
			dec[declen - 1] != 0xBC) {
		rv = SC_ERROR_SM_AUTHENTICATION_FAILED;
		goto cleanup;
	}

	hilen = 0;
	memcpy(hash_in + hilen, dec + 1, card_pad);
	hilen += card_pad;
	memcpy(hash_in + hilen, priv->dh_icc_pub, priv->dh_icc_pub_len);
	hilen += priv->dh_icc_pub_len;
	memcpy(hash_in + hilen, resp, sizeof(cie_sn_ifd));
	hilen += sizeof(cie_sn_ifd);
	memcpy(hash_in + hilen, rndifd, sizeof(rndifd));
	hilen += sizeof(rndifd);
	memcpy(hash_in + hilen, priv->dh_pub, priv->dh_pub_len);
	hilen += priv->dh_pub_len;
	memcpy(hash_in + hilen, priv->dh_g, priv->dh_g_len);
	hilen += priv->dh_g_len;
	memcpy(hash_in + hilen, priv->dh_p, priv->dh_p_len);
	hilen += priv->dh_p_len;
	memcpy(hash_in + hilen, priv->dh_q, priv->dh_q_len);
	hilen += priv->dh_q_len;
	rv = cie_sha256(card->ctx, hash_in, hilen, hash);
	if (rv != SC_SUCCESS)
		goto cleanup;
	if (CRYPTO_memcmp(hash, dec + 1 + card_pad, sizeof(hash)) != 0) {
		sc_log(card->ctx, "CIE: internal authentication failed");
		rv = SC_ERROR_SM_AUTHENTICATION_FAILED;
		goto cleanup;
	}

	/* IAS::DAPP replaces the initial SSC with the low four bytes of
	 * each challenge, card first and terminal second. */
	memcpy(priv->ssc, challenge + 4, 4);
	memcpy(priv->ssc + 4, rndifd + 4, 4);
	rv = SC_SUCCESS;

cleanup:
	sc_mem_clear(prnd, sizeof(prnd));
	sc_mem_clear(hash_in, sizeof(hash_in));
	sc_mem_clear(tosign, sizeof(tosign));
	sc_mem_clear(hash, sizeof(hash));
	return rv;
}

#ifndef OPENSSL_NO_CMS
/*
 * CIE 3.0, section 6.10.5. Client authentication needs four signed
 * digests. OpenCIE's VerifyLdsSecurityObject also treats the group
 * numbers A1..A5 as octets, even when encoded as negative INTEGERs.
 */
static int
cie_parse_lds(struct cie_sod *sod, const u8 *p, size_t len)
{
	const u8 *end = p + len;
	struct cie_tlv seq, version, alg, groups, item, id, hash;
	static const u8 sha2[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02};
	unsigned int seen = 0;
	static const u8 tags[] = {0x1B, 0xA2, 0xA3, 0xA4};

	if (cie_tlv_next(&p, end, &seq) || seq.tag != 0x30 || p != end)
		return SC_ERROR_INVALID_DATA;
	p = seq.val;
	if (cie_tlv_next(&p, end, &version) || version.tag != 2 || version.len != 1 ||
			cie_tlv_next(&p, end, &alg) || alg.tag != 0x30 ||
			cie_tlv_next(&p, end, &groups) || groups.tag != 0x30)
		return SC_ERROR_INVALID_DATA;
	if (version.val[0] == 1) {
		if (cie_tlv_next(&p, end, &item) || item.tag != 0x30)
			return SC_ERROR_INVALID_DATA;
	} else if (version.val[0] != 0)
		return SC_ERROR_INVALID_DATA;
	if (p != end)
		return SC_ERROR_INVALID_DATA;

	p = alg.val;
	end = p + alg.len;
	if (cie_tlv_next(&p, end, &item) || item.tag != 6 || item.len != sizeof(sha2) + 1 ||
			memcmp(item.val, sha2, sizeof(sha2)) ||
			(p != end && (end - p != 2 || p[0] != 5 || p[1] != 0)))
		return SC_ERROR_INVALID_DATA;
	if (item.val[sizeof(sha2)] == 1)
		sod->md = EVP_sha256();
	else if (item.val[sizeof(sha2)] == 3)
		sod->md = EVP_sha512();
	else
		return SC_ERROR_NOT_SUPPORTED;

	p = groups.val;
	end = p + groups.len;
	while (p < end) {
		const u8 *q;
		unsigned int index;

		if (cie_tlv_next(&p, end, &item) || item.tag != 0x30)
			return SC_ERROR_INVALID_DATA;
		q = item.val;
		if (cie_tlv_next(&q, p, &id) || id.tag != 2 ||
				!(id.len == 1 || (id.len == 2 && id.val[0] == 0 && id.val[1] >= 0x80)) ||
				cie_tlv_next(&q, p, &hash) || hash.tag != 4 ||
				hash.len != (size_t)EVP_MD_size(sod->md) || q != p)
			return SC_ERROR_INVALID_DATA;
		for (index = 0; index < CIE_DIGEST_COUNT; index++) {
			if (tags[index] != id.val[id.len - 1])
				continue;
			if (seen & (1u << index))
				return SC_ERROR_INVALID_DATA;
			seen |= 1u << index;
			memcpy(sod->digest[index], hash.val, hash.len);
			break;
		}
	}
	return seen == (1u << CIE_DIGEST_COUNT) - 1 ? SC_SUCCESS : SC_ERROR_INVALID_DATA;
}
#endif

static int
cie_verify_sod(struct cie_priv *priv, const u8 *p, size_t len)
{
#ifdef OPENSSL_NO_CMS
	return SC_ERROR_NOT_SUPPORTED;
#else
	struct cie_tlv outer;
	const u8 *end = p + len;
	CMS_ContentInfo *cms = NULL;
	X509_STORE *store = NULL;
	STACK_OF(CMS_SignerInfo) * signers;
	CMS_SignerInfo *si;
	X509_ALGOR *md, *sig;
	X509 *signer = NULL;
	BIO *out = NULL;
	char *content;
	long size;
	char oid[32];
	int rv = SC_ERROR_SM_AUTHENTICATION_FAILED;

	if (cie_tlv_next(&p, end, &outer) || outer.tag != 0x77)
		return SC_ERROR_INVALID_DATA;
	end = p;
	p = outer.val;
	cms = d2i_CMS_ContentInfo(NULL, &p, (long)outer.len);
	if (!cms || p != end || OBJ_obj2nid(CMS_get0_type(cms)) != NID_pkcs7_signed ||
			CMS_is_detached(cms) != 0 || !CMS_get0_eContentType(cms) ||
			OBJ_obj2txt(oid, sizeof(oid), CMS_get0_eContentType(cms), 1) <= 0 ||
			strcmp(oid, "2.23.136.1.1.1"))
		goto done;
	signers = CMS_get0_SignerInfos(cms);
	if (sk_CMS_SignerInfo_num(signers) != 1)
		goto done;
	si = sk_CMS_SignerInfo_value(signers, 0);
	CMS_SignerInfo_get0_algs(si, NULL, NULL, &md, &sig);
	if (CMS_signed_get_attr_count(si) <= 0 ||
			(OBJ_obj2nid(md->algorithm) != NID_sha256 && OBJ_obj2nid(md->algorithm) != NID_sha512) ||
			(OBJ_obj2nid(sig->algorithm) != NID_rsaEncryption &&
					OBJ_obj2nid(sig->algorithm) != NID_sha256WithRSAEncryption &&
					OBJ_obj2nid(sig->algorithm) != NID_rsassaPss))
		goto done;

	/* Document Signers are not S/MIME signers. Use only the configured
	 * CSCA roots, with normal chain and time checks. */
	store = X509_STORE_new();
	out = BIO_new(BIO_s_mem());
	if (!out || !store || !X509_STORE_load_locations(store, priv->csca_file, NULL) ||
			!X509_STORE_set_purpose(store, X509_PURPOSE_ANY) ||
			CMS_verify(cms, NULL, store, NULL, out, CMS_BINARY | CMS_NOCRL) != 1)
		goto done;
	CMS_SignerInfo_get0_algs(si, NULL, &signer, NULL, NULL);
	if (!signer || X509_check_ca(signer) || !(X509_get_key_usage(signer) & KU_DIGITAL_SIGNATURE))
		goto done;
	size = BIO_get_mem_data(out, &content);
	if (size > 0)
		rv = cie_parse_lds(&priv->sod, (const u8 *)content, (size_t)size);
done:
	BIO_free(out);
	X509_STORE_free(store);
	CMS_ContentInfo_free(cms);
	return rv;
#endif
}

static int
cie_check_digest(const struct cie_sod *sod, enum cie_digest group, const u8 *data, size_t len)
{
	u8 hash[EVP_MAX_MD_SIZE];
	unsigned int size;

	if (!sod->md || EVP_Digest(data, len, hash, &size, sod->md, NULL) != 1 ||
			CRYPTO_memcmp(hash, sod->digest[group], size))
		return SC_ERROR_SM_AUTHENTICATION_FAILED;
	return SC_SUCCESS;
}

/* Bind the values used by GET DATA to the signed EF.DH DomainParameters. */
static int
cie_check_dh(const struct cie_priv *priv, const u8 *data, size_t len)
{
	const u8 *p = data;
	const u8 *values[] = {priv->dh_p, priv->dh_q, priv->dh_g};
	size_t sizes[] = {priv->dh_p_len, priv->dh_q_len, priv->dh_g_len};
	struct cie_tlv seq, field;
	size_t i;
	int rv;

	if (cie_tlv_next(&p, data + len, &seq) || seq.tag != 0x7F49)
		return SC_ERROR_INVALID_DATA;
	rv = cie_check_digest(&priv->sod, CIE_DIGEST_DH, data, p - data);
	if (rv != SC_SUCCESS)
		return rv;
	for (i = 0; i < 3; i++) {
		if (!cie_tlv_find(seq.val, seq.len, 0x81 + i, &field))
			return SC_ERROR_INVALID_DATA;
		while (field.len && !*field.val) {
			field.val++;
			field.len--;
		}
		while (sizes[i] && !*values[i]) {
			values[i]++;
			sizes[i]--;
		}
		if (!field.len || field.len != sizes[i] || memcmp(field.val, values[i], field.len))
			return SC_ERROR_SM_AUTHENTICATION_FAILED;
	}
	return SC_SUCCESS;
}

static int
cie_read_dapp_pubkey(sc_card_t *card, struct cie_priv *priv)
{
	u8 der[CIE_BUF_SIZE];
	size_t derlen = 0;
	const u8 *mod = NULL, *exp = NULL;
	size_t modlen = 0, explen = 0;
	int rv;

	rv = cie_read_ef_plain(card, CIE_FID_INT_KPUB, der, sizeof(der),
			&derlen);
	if (rv != SC_SUCCESS)
		return rv;
	if (priv->csca_file) {
		const u8 *p = der;
		struct cie_tlv key;

		if (cie_tlv_next(&p, der + derlen, &key) || key.tag != 0x30)
			return SC_ERROR_INVALID_DATA;
		rv = cie_check_digest(&priv->sod, CIE_DIGEST_DAPP, der, p - der);
		LOG_TEST_RET(card->ctx, rv, "CIE chip key does not match EF.SOD");
	}
	rv = cie_parse_rsa_pubkey(der, derlen, &mod, &modlen, &exp, &explen);
	if (rv != SC_SUCCESS)
		return rv;
	memcpy(priv->dapp_mod, mod, modlen);
	priv->dapp_mod_len = modlen;
	memcpy(priv->dapp_exp, exp, explen);
	priv->dapp_exp_len = explen;
	return SC_SUCCESS;
}

static int
cie_reader_lock_obtained(sc_card_t *card, int was_reset)
{
	struct cie_priv *priv = DRVDATA(card);

	if (was_reset && priv) {
		cie_invalidate_session(priv);
		priv->reader_reset = 1;
	}
	return SC_SUCCESS;
}

static int
cie_handshake(sc_card_t *card)
{
	struct cie_priv *priv = DRVDATA(card);
	u8 pan[128], dh[2048];
	size_t dhlen = 0;
	size_t panlen = 0;
	int rv;

	cie_invalidate_session(priv);
	rv = cie_select_mgmt(card, priv->family);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_read_ef_plain(card, CIE_FID_PAN, pan, sizeof(pan), &panlen);
	if (rv != SC_SUCCESS) {
		rv = cie_select_mf(card);
		if (rv != SC_SUCCESS)
			return rv;
		rv = cie_read_ef_plain(card, CIE_FID_PAN, pan, sizeof(pan),
				&panlen);
		if (rv != SC_SUCCESS)
			return rv;
	}
	card->serialnr.len = 0;
	if (panlen >= 11) {
		memcpy(card->serialnr.value, pan + 5, 6);
		card->serialnr.len = 6;
	} else if (panlen > 0) {
		card->serialnr.len = panlen > SC_MAX_SERIALNR ? SC_MAX_SERIALNR : panlen;
		memcpy(card->serialnr.value, pan, card->serialnr.len);
	}

	if (priv->csca_file) {
		rv = cie_read_ef_plain(card, CIE_FID_DH, dh, sizeof(dh), &dhlen);
		if (rv != SC_SUCCESS)
			return rv;
	}
	rv = cie_select_aid(card, cie_aid, sizeof(cie_aid));
	if (rv != SC_SUCCESS)
		return rv;
	if (priv->csca_file) {
		u8 *sod = malloc(CIE_SOD_MAX_SIZE);
		size_t len;

		if (!sod)
			return SC_ERROR_OUT_OF_MEMORY;
		rv = cie_read_ef_plain(card, CIE_FID_SOD, sod, CIE_SOD_MAX_SIZE, &len);
		if (rv == SC_SUCCESS)
			rv = cie_verify_sod(priv, sod, len);
		free(sod);
		LOG_TEST_RET(card->ctx, rv, "CIE SOD verification failed");
	}
	rv = cie_read_dapp_pubkey(card, priv);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_init_dh_param(card, priv);
	if (rv != SC_SUCCESS)
		return rv;
	if (priv->csca_file) {
		rv = cie_check_dh(priv, dh, dhlen);
		LOG_TEST_RET(card->ctx, rv, "CIE DH parameters do not match EF.SOD");
	}
	rv = cie_init_ext_auth(card, priv);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_dh_exchange(card, priv);
	if (rv == SC_SUCCESS)
		rv = cie_dapp(card, priv);
	if (rv != SC_SUCCESS) {
		cie_invalidate_session(priv);
		return rv;
	}
	return SC_SUCCESS;
}

/*
 * Clear a stale SM session before sending plain APDUs. If the reader
 * already reported a reset, resetting again would disrupt other clients.
 */
static int
cie_ensure_sm(sc_card_t *card)
{
	struct cie_priv *priv = DRVDATA(card);
	int rv;

	if (priv == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (priv->sm_ready)
		return SC_SUCCESS;
	if (!priv->reader_reset) {
		rv = sc_reset(card, 0);
		if (rv != SC_SUCCESS)
			return rv;
	}
	return cie_handshake(card);
}

static int
cie_read_ef_id_servizi(sc_card_t *card)
{
	u8 buf[1024];
	size_t len = 0;

	return cie_read_ef_plain(card, CIE_FID_ID_SERVIZI, buf, sizeof(buf),
			&len);
}

static int
cie_probe_card(sc_card_t *card, int family)
{
	int rv;

	rv = cie_select_mgmt(card, family);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_select_aid(card, cie_aid, sizeof(cie_aid));
	if (rv != SC_SUCCESS)
		return rv;
	return cie_read_ef_id_servizi(card);
}
static int
cie_atr_contains(const sc_card_t *card, const u8 *pat, size_t plen)
{
	size_t i;

	if (plen == 0 || card->atr.len < plen)
		return 0;
	for (i = 0; i + plen <= card->atr.len; i++) {
		if (memcmp(card->atr.value + i, pat, plen) == 0)
			return 1;
	}
	return 0;
}

/* Family patterns follow cie-pkcs11/CSP/ATR.cpp. Confirm with cie_probe_card(). */
static int
cie_family_from_atr(const sc_card_t *card)
{
	static const u8 nxp[] = {0x80, 0x31, 0x80, 0x65, 0x49, 0x54,
			0x4E, 0x58, 0x50};
	/* Include the contactless ATR interface bytes. Contact cards such
	 * as the Uruguayan ID share the Gemalto historical bytes. */
	static const u8 gemalto[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0xB0, 0x85,
			0x04, 0x00, 0x11};
	static const u8 gemalto2[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0xB0, 0x85,
			0x03, 0x00, 0xEF};
	static const u8 stm[] = {0x80, 0x66, 0x47, 0x50, 0x00, 0xB8, 0x00,
			0x7F};
	static const u8 stm2[] = {0x3B, 0x80, 0x80, 0x01, 0x01};
	static const u8 stm3[] = {0x80, 0x01, 0x80, 0x66, 0x47, 0x50, 0x00,
			0xB8, 0x00, 0x94, 0x82, 0x90, 0x00, 0xC5};
	static const u8 actalis[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65,
			0x49, 0x54, 0x4A, 0x34, 0x41, 0x12, 0x0F, 0xFF,
			0x82, 0x90, 0x00, 0x88};
	static const u8 actalis_2023[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65,
			0x49, 0x54, 0x4A, 0x34, 0x43, 0x12, 0x0F, 0xFF,
			0x82, 0x90, 0x00, 0x8A};
	static const u8 actalis_b946[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65,
			0x49, 0x54, 0x4A, 0x34, 0x4C, 0x12, 0x0F, 0xFF,
			0x82, 0x90, 0x00, 0x85};
	static const u8 bit4id[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65,
			0x49, 0x54, 0x4A, 0x34, 0x42, 0x12, 0x0F, 0xFF,
			0x82, 0x90, 0x00, 0x8B};
	static const u8 bit4id_2023[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65,
			0x49, 0x54, 0x4A, 0x34, 0x44, 0x12, 0x0F, 0xFF,
			0x82, 0x90, 0x00, 0x8D};
	static const u8 bit4id_b9547[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65,
			0x49, 0x54, 0x4A, 0x34, 0x49, 0x12, 0x0F, 0xFF,
			0x82, 0x90, 0x00, 0x80};
	static const u8 itj4[] = {0x80, 0x31, 0x80, 0x65, 0x49, 0x54,
			0x4A, 0x34};

	if (cie_atr_contains(card, nxp, sizeof(nxp)))
		return CIE_FAMILY_NXP;
	if (cie_atr_contains(card, gemalto, sizeof(gemalto)) ||
			cie_atr_contains(card, gemalto2, sizeof(gemalto2)))
		return CIE_FAMILY_GEMALTO;
	if (cie_atr_contains(card, stm3, sizeof(stm3)) ||
			cie_atr_contains(card, stm, sizeof(stm)) ||
			(card->atr.len == sizeof(stm2) && !memcmp(card->atr.value, stm2, sizeof(stm2))))
		return CIE_FAMILY_STM;
	if (cie_atr_contains(card, actalis, sizeof(actalis)) ||
			cie_atr_contains(card, actalis_2023, sizeof(actalis_2023)) ||
			cie_atr_contains(card, actalis_b946, sizeof(actalis_b946)))
		return CIE_FAMILY_ACTALIS;
	if (cie_atr_contains(card, bit4id, sizeof(bit4id)) ||
			cie_atr_contains(card, bit4id_2023, sizeof(bit4id_2023)) ||
			cie_atr_contains(card, bit4id_b9547, sizeof(bit4id_b9547)))
		return CIE_FAMILY_BIT4ID;
	/* ITJ4 fallback follows get_family_type() in OpenCIE-PKCS11,
	 * shared/src/csp/atr.cpp (Gianluca Boiano, LGPL-3.0-or-later). */
	if (cie_atr_contains(card, itj4, sizeof(itj4)))
		return CIE_FAMILY_ACTALIS;
	return CIE_FAMILY_UNKNOWN;
}

static int
cie_match_card(sc_card_t *card)
{
	int family = cie_family_from_atr(card);

	if (family == CIE_FAMILY_UNKNOWN)
		return 0;
	return cie_probe_card(card, family) == SC_SUCCESS;
}

static int
cie_configure_sod(sc_card_t *card, struct cie_priv *priv)
{
	const scconf_block *block = sc_get_conf_block(card->ctx, "card_driver", "cie", 1);
	const char *verify = scconf_get_str(block, "verify_sod", "true");

	/* scconf_get_bool also treats misspelled values as false. */
	if (!strcasecmp(verify, "false")) {
		sc_log(card->ctx, "CIE passive authentication disabled by configuration");
		return SC_SUCCESS;
	}
	if (strcasecmp(verify, "true"))
		return SC_ERROR_INCONSISTENT_CONFIGURATION;

	priv->csca_file = scconf_get_str(block, "csca_file", NULL);
	if (!priv->csca_file) {
#ifdef _WIN32
		char dir[PATH_MAX];
		size_t len = sizeof(dir) - 1;
		int rv = sc_ctx_win32_get_config_value(NULL, "ProfileDir", NULL, dir, &len);

		if (rv != SC_SUCCESS || !len || !dir[0])
			return SC_ERROR_INCONSISTENT_CONFIGURATION;
		dir[len] = '\0';
		rv = snprintf(priv->csca_path, sizeof(priv->csca_path), "%s\\cie-csca.pem", dir);
		if (rv < 0 || (size_t)rv >= sizeof(priv->csca_path))
			return SC_ERROR_BUFFER_TOO_SMALL;
		priv->csca_file = priv->csca_path;
#else
		priv->csca_file = CIE_CSCA_FILE;
#endif
	}
	return *priv->csca_file ? SC_SUCCESS : SC_ERROR_INCONSISTENT_CONFIGURATION;
}

static int
cie_init(sc_card_t *card)
{
	struct cie_priv *priv;
	unsigned long flags;
	int rv;

	priv = calloc(1, sizeof(*priv));
	if (priv == NULL)
		return SC_ERROR_OUT_OF_MEMORY;
	card->drv_data = priv;
	rv = cie_configure_sod(card, priv);
	if (rv != SC_SUCCESS) {
		cie_finish(card);
		return rv;
	}
	priv->family = cie_family_from_atr(card);
	if (priv->family == CIE_FAMILY_UNKNOWN) {
		cie_finish(card);
		return SC_ERROR_INVALID_CARD;
	}

	card->type = SC_CARD_TYPE_CIE_3_0;
	card->max_recv_size = 256;
	card->max_send_size = 0xE7;

	flags = SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01 |
		SC_ALGORITHM_RSA_HASH_NONE | SC_ALGORITHM_RSA_HASH_SHA1 |
		SC_ALGORITHM_RSA_HASH_SHA224 | SC_ALGORITHM_RSA_HASH_SHA256 |
		SC_ALGORITHM_RSA_HASH_SHA384 | SC_ALGORITHM_RSA_HASH_SHA512;
	rv = _sc_card_add_rsa_alg(card, 2048, flags, 0);
	if (rv != SC_SUCCESS) {
		cie_finish(card);
		return rv;
	}

	/* The emulation covers the whole card. */
	sc_free_apps(card);
	card->app_count = 0;

	rv = cie_handshake(card);
	if (rv != SC_SUCCESS)
		cie_finish(card);
	return rv;
}

static int
cie_finish(sc_card_t *card)
{
	struct cie_priv *priv = DRVDATA(card);

	if (priv != NULL) {
		sc_mem_clear(priv, sizeof(*priv));
		free(priv);
		card->drv_data = NULL;
	}
	return SC_SUCCESS;
}

static int
cie_select_file(sc_card_t *card, const struct sc_path *path,
		struct sc_file **file_out)
{
	unsigned int fid;
	unsigned int sw = 0;
	int rv;

	if (file_out != NULL)
		*file_out = NULL;
	if (path->len < 2 || path->type == SC_PATH_TYPE_DF_NAME)
		return SC_ERROR_INVALID_ARGUMENTS;
	fid = ((unsigned int)path->value[path->len - 2] << 8) |
	      path->value[path->len - 1];

	if (fid != 0x3F00) {
		u8 fbuf[2] = {(u8)(fid >> 8), (u8)(fid & 0xFF)};
		rv = cie_ensure_sm(card);
		if (rv != SC_SUCCESS)
			return rv;
		DRVDATA(card)->cert_selected = 0;
		rv = cie_sm_send(card, 0x00, 0xA4, 0x02, 0x04, fbuf, 2, -1,
				NULL, 0, NULL, &sw);
		if (rv != SC_SUCCESS)
			return rv;
		if (sw != 0x9000)
			return cie_check_sw(card, sw);
		DRVDATA(card)->cert_selected = fid == CIE_FID_CERT;
	}

	if (file_out != NULL) {
		struct sc_file *file = sc_file_new();
		if (file == NULL)
			return SC_ERROR_OUT_OF_MEMORY;
		file->path = *path;
		file->type = fid == 0x3F00 ? SC_FILE_TYPE_DF : SC_FILE_TYPE_WORKING_EF;
		file->ef_structure = SC_FILE_EF_TRANSPARENT;
		/* Use the known DER length to avoid a further EOF probe. */
		if (fid == CIE_FID_CERT && DRVDATA(card)->cert_len)
			file->size = DRVDATA(card)->cert_len;
		else
			file->size = fid == 0x3F00 ? 0 : CIE_CERT_MAX_SIZE;
		*file_out = file;
	}
	return SC_SUCCESS;
}

static int
cie_read_binary(sc_card_t *card, unsigned int idx, u8 *buf,
		size_t count, unsigned long *flags)
{
	struct cie_priv *priv = DRVDATA(card);
	size_t got = 0;
	unsigned int sw = 0;
	int rv;

	(void)flags;
	if (count == 0)
		return 0;
	if (idx > 0x7FFF)
		return SC_ERROR_OFFSET_TOO_LARGE;
	/* A new handshake cannot restore the selected EF or PIN. */
	if (!priv->sm_ready)
		return SC_ERROR_SM_NOT_INITIALIZED;
	if (priv->cert_selected && priv->cert_len) {
		if (idx >= priv->cert_len)
			return SC_ERROR_FILE_END_REACHED;
		count = MIN(count, priv->cert_len - idx);
	}
	/* The middleware reads EF contents 128 bytes at a time; larger SM
	 * responses do not fit the card's short-APDU response buffer. */
	if (count > 128)
		count = 128;
	rv = cie_sm_send(card, 0x00, 0xB0, (u8)(idx >> 8),
			(u8)(idx & 0xFF), NULL, 0, (int)count, buf, count,
			&got, &sw);
	if (rv != SC_SUCCESS)
		return rv;
	/* Only a verified DO 99 permits rebuilding READ BINARY with a
	 * corrected DO 97. Short Le=00 means 256, never zero. */
	if ((sw >> 8) == 0x6C && priv->sm_ready) {
		size_t le = (sw & 0xFF) ? (sw & 0xFF) : 256;
		if (le > count)
			return SC_ERROR_BUFFER_TOO_SMALL;
		rv = cie_sm_send(card, 0x00, 0xB0, (u8)(idx >> 8), (u8)idx,
				NULL, 0, (int)le, buf, le, &got, &sw);
		if (rv != SC_SUCCESS)
			return rv;
	}
	if (sw == 0x6B00 || (sw == 0x6282 && !got))
		return SC_ERROR_FILE_END_REACHED;
	if (sw != 0x9000 && sw != 0x6282)
		return cie_check_sw(card, sw);
	if (!got || got > count)
		return SC_ERROR_INVALID_DATA;
	/* Without SOD verification, learn the DER boundary on the first
	 * read. A complete header suffices even if the body spans APDUs. */
	if (priv->cert_selected && !priv->csca_file && !idx && buf && buf[0] == 0x30) {
		const u8 *p = buf;
		unsigned int cla, tag;
		size_t len;

		rv = sc_asn1_read_tag(&p, got, &cla, &tag, &len);
		if ((rv == SC_SUCCESS || rv == SC_ERROR_ASN1_END_OF_CONTENTS) &&
				len && len <= CIE_CERT_MAX_SIZE - (size_t)(p - buf)) {
			priv->cert_len = (p - buf) + len;
			got = MIN(got, priv->cert_len);
		}
	}
	return (int)got;
}

static int
cie_set_security_env(sc_card_t *card,
		const sc_security_env_t *env, int se_num)
{
	struct cie_priv *priv = DRVDATA(card);

	(void)se_num;
	if (priv == NULL || env == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;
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
cie_compute_signature(sc_card_t *card, const u8 *data,
		size_t datalen, u8 *out, size_t outlen)
{
	struct cie_priv *priv = DRVDATA(card);
	u8 encoded[512];
	u8 mse[16];
	u8 key_ref;
	size_t mselen = 0;
	size_t got = 0;
	unsigned int sw = 0;
	unsigned long flags, hash;
	int rv;

	if (priv == NULL)
		return SC_ERROR_SM_NOT_INITIALIZED;
	/* A reset invalidates both the security environment and the login.
	 * Report the lost login first so PKCS#11 can clear its slot state. */
	if (!priv->sm_ready)
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	if (!priv->sec_env_valid)
		return SC_ERROR_SM_NOT_INITIALIZED;
	if (out == NULL || data == NULL || outlen < 256)
		return SC_ERROR_BUFFER_TOO_SMALL;
	if (priv->sec_env.algorithm != SC_ALGORITHM_RSA ||
			priv->sec_env.key_size_bits != 2048)
		return SC_ERROR_NOT_SUPPORTED;
	key_ref = priv->sec_env.key_ref[0];

	flags = priv->sec_env.algorithm_flags;
	if ((flags & SC_ALGORITHM_RSA_PADS) !=
			SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01)
		return SC_ERROR_NOT_SUPPORTED;
	/* As in IAS::Sign, INTERNAL AUTHENTICATE applies the type 1 padding.
	 * With HASH_NONE the caller already supplied the data to be padded. */
	hash = flags & SC_ALGORITHM_RSA_HASHES & ~SC_ALGORITHM_RSA_HASH_NONE;
	if (hash != 0) {
		size_t elen = sizeof(encoded);
		rv = sc_pkcs1_encode(card->ctx,
				hash | SC_ALGORITHM_RSA_PAD_NONE,
				data, datalen, encoded, &elen, 2048, NULL);
		if (rv != SC_SUCCESS)
			return rv;
		data = encoded;
		datalen = elen;
	}
	if (datalen == 0 || datalen > 245)
		return SC_ERROR_INVALID_ARGUMENTS;

	mselen = 0;
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x80,
			(const u8 *)"\x02", 1);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x84, &key_ref, 1);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_sm_send(card, 0x00, 0x22, 0x41, 0xA4, mse, mselen, -1,
			NULL, 0, NULL, &sw);
	if (rv != SC_SUCCESS)
		return rv;
	if (sw != 0x9000)
		return cie_check_sw(card, sw);

	rv = cie_sm_send(card, 0x00, 0x88, 0x00, 0x00, data, datalen, -1,
			out, outlen, &got, &sw);
	if (rv != SC_SUCCESS)
		return rv;
	if (sw != 0x9000)
		return cie_check_sw(card, sw);
	if (got != 256)
		return SC_ERROR_INVALID_DATA;
	return (int)got;
}

static int
cie_pin_result(sc_card_t *card, unsigned int sw,
		struct sc_pin_cmd_data *data)
{
	if ((sw & 0xFFF0) == 0x63C0)
		data->pin1.tries_left = sw & 0x0F;
	else if (sw == 0x6983)
		data->pin1.tries_left = 0;
	if (sw == 0x6700)
		return SC_ERROR_INVALID_PIN_LENGTH;
	if (sw == 0x6300)
		return SC_ERROR_PIN_CODE_INCORRECT;
	return cie_check_sw(card, sw);
}

static int
cie_valid_pin(const u8 *pin, size_t len)
{
	size_t i;

	if (!pin || len != 8)
		return 0;
	for (i = 0; i < len; i++)
		if (pin[i] < '0' || pin[i] > '9')
			return 0;
	return 1;
}

/* OpenCIE cie_enable.cpp hashes nine serial bytes and the ASN.1 extent
 * of EF.Cert_CIE. Check both before reporting a successful login. */
static int
cie_check_private_files(sc_card_t *card)
{
	struct cie_priv *priv = DRVDATA(card);
	u8 data[CIE_CERT_MAX_SIZE];
	sc_path_t path;
	size_t used = 0;
	int rv;

	sc_format_path("3F001002", &path);
	rv = cie_select_file(card, &path, NULL);
	if (rv != SC_SUCCESS)
		goto done;
	rv = cie_read_binary(card, 0, data, sizeof(data), NULL);
	if (rv < 9) {
		if (rv >= 0)
			rv = SC_ERROR_INVALID_DATA;
		goto done;
	}
	rv = cie_check_digest(&priv->sod, CIE_DIGEST_SERIAL, data, 9);
	if (rv != SC_SUCCESS)
		goto done;

	sc_format_path("3F001003", &path);
	rv = cie_select_file(card, &path, NULL);
	if (rv != SC_SUCCESS)
		goto done;
	while (used < sizeof(data)) {
		const u8 *p = data;
		struct cie_tlv cert;

		rv = cie_read_binary(card, (unsigned int)used, data + used, sizeof(data) - used, NULL);
		if (rv < 0)
			goto done;
		if (!rv)
			break;
		used += rv;
		/* Stop at the DER boundary, excluding any EF padding. */
		if (cie_tlv_next(&p, data + used, &cert) == SC_SUCCESS && cert.tag == 0x30) {
			rv = cie_check_digest(&priv->sod, CIE_DIGEST_CERT, data, p - data);
			if (rv == SC_SUCCESS)
				priv->cert_len = p - data;
			goto done;
		}
	}
	rv = SC_ERROR_INVALID_DATA;
done:
	sc_mem_clear(data, sizeof(data));
	if (rv != SC_SUCCESS) {
		sc_log(card->ctx, "CIE passive authentication failed after PIN verification");
		cie_invalidate_session(priv);
	}
	return rv;
}

static int
cie_pin_cmd(sc_card_t *card, struct sc_pin_cmd_data *data)
{
	struct cie_priv *priv = DRVDATA(card);
	u8 ref;
	u8 buf[32];
	size_t len;
	unsigned int sw = 0;
	int rv;

	if (data == NULL || priv == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (data->flags & SC_PIN_CMD_USE_PINPAD)
		return SC_ERROR_NOT_SUPPORTED;
	if (data->pin_reference != CIE_PIN_REF &&
			(data->cmd != SC_PIN_CMD_GET_INFO || data->pin_reference != CIE_PUK_REF))
		return SC_ERROR_NOT_SUPPORTED;
	ref = (u8)data->pin_reference;
	data->pin1.tries_left = -1;

	switch (data->cmd) {
	case SC_PIN_CMD_GET_INFO:
		data->pin1.max_tries = ref == CIE_PUK_REF ? 10 : 3;
		/* Losing SM ends the login. Establishing SM alone does not verify the PIN. */
		data->pin1.logged_in = ref == CIE_PIN_REF && !priv->sm_ready
						       ? SC_PIN_STATE_LOGGED_OUT
						       : SC_PIN_STATE_UNKNOWN;
		return SC_SUCCESS;
	case SC_PIN_CMD_VERIFY:
		if (!cie_valid_pin(data->pin1.data, data->pin1.len))
			return SC_ERROR_INVALID_PIN_LENGTH;
		rv = cie_ensure_sm(card);
		if (rv != SC_SUCCESS)
			return rv;
		rv = cie_sm_send(card, 0x00, 0x20, 0x00, ref,
				data->pin1.data, data->pin1.len, -1, NULL, 0,
				NULL, &sw);
		if (rv != SC_SUCCESS)
			return rv;
		if (sw == 0x9000 && priv->csca_file)
			return cie_check_private_files(card);
		return cie_pin_result(card, sw, data);
	case SC_PIN_CMD_CHANGE:
		if (!cie_valid_pin(data->pin1.data, data->pin1.len) ||
				!cie_valid_pin(data->pin2.data, data->pin2.len))
			return SC_ERROR_INVALID_PIN_LENGTH;
		rv = cie_ensure_sm(card);
		if (rv != SC_SUCCESS)
			return rv;
		memcpy(buf, data->pin1.data, 8);
		memcpy(buf + 8, data->pin2.data, 8);
		len = 16;
		rv = cie_sm_send(card, 0x00, 0x24, 0x00, ref, buf, len, -1,
				NULL, 0, NULL, &sw);
		sc_mem_clear(buf, sizeof(buf));
		if (rv != SC_SUCCESS)
			return rv;
		return cie_pin_result(card, sw, data);
	case SC_PIN_CMD_UNBLOCK:
		if (!cie_valid_pin(data->pin1.data, data->pin1.len) ||
				!cie_valid_pin(data->pin2.data, data->pin2.len))
			return SC_ERROR_INVALID_PIN_LENGTH;
		rv = cie_ensure_sm(card);
		if (rv != SC_SUCCESS)
			return rv;
		rv = cie_sm_send(card, 0x00, 0x20, 0x00, CIE_PUK_REF,
				data->pin1.data, data->pin1.len, -1, NULL, 0,
				NULL, &sw);
		if (rv != SC_SUCCESS)
			return rv;
		if (sw != 0x9000)
			return cie_pin_result(card, sw, data);
		rv = cie_sm_send(card, 0x00, 0x2C, 0x03, ref, NULL, 0, -1,
				NULL, 0, NULL, &sw);
		if (rv != SC_SUCCESS)
			return rv;
		if (sw != 0x9000)
			return cie_pin_result(card, sw, data);
		rv = cie_sm_send(card, 0x00, 0x2C, 0x02, ref, data->pin2.data,
				data->pin2.len, -1, NULL, 0, NULL, &sw);
		if (rv != SC_SUCCESS)
			return rv;
		return cie_pin_result(card, sw, data);
	default:
		return SC_ERROR_NOT_SUPPORTED;
	}
}

static int
cie_logout(sc_card_t *card)
{
	struct cie_priv *priv = DRVDATA(card);
	int rv;

	if (priv == NULL)
		return SC_SUCCESS;
	cie_invalidate_session(priv);
	rv = sc_reset(card, 0);
	if (rv != SC_SUCCESS)
		return rv;
	return cie_handshake(card);
}

struct sc_card_driver *
sc_get_cie_driver(void)
{
	struct sc_card_driver *iso_drv = sc_get_iso7816_driver();

	/* Keep ISO response handling. Generic file, data and challenge
	 * commands would bypass the CIE secure messaging channel. */
	cie_ops.check_sw = iso_drv->ops->check_sw;
	cie_ops.get_response = iso_drv->ops->get_response;
	cie_ops.process_fci = iso_drv->ops->process_fci;
	cie_ops.construct_fci = iso_drv->ops->construct_fci;
	cie_ops.match_card = cie_match_card;
	cie_ops.init = cie_init;
	cie_ops.finish = cie_finish;
	cie_ops.select_file = cie_select_file;
	cie_ops.read_binary = cie_read_binary;
	cie_ops.set_security_env = cie_set_security_env;
	cie_ops.compute_signature = cie_compute_signature;
	cie_ops.pin_cmd = cie_pin_cmd;
	cie_ops.logout = cie_logout;
	cie_ops.card_reader_lock_obtained = cie_reader_lock_obtained;

	return &cie_drv;
}

#endif /* ENABLE_OPENSSL */
