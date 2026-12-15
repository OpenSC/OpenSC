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
 *
 * The card is accessed through a secure messaging channel. The session keys
 * come from a Diffie-Hellman exchange followed by the DAPP mutual
 * authentication (sections 6.10.2-6.10.4). Once the keys are known, the
 * channel is handled by the generic ISO 7816-4 secure messaging code in
 * src/sm/sm-iso.c; this driver only provides the cryptographic callbacks.
 *
 * Trust model. The specification also requires the terminal to check the
 * chip's internal-authentication key (EF.Int.Kpub) against the Document
 * Signer through EF.SOD (sections 6.10.4 and 6.10.5). That check is what
 * makes the channel resistant to a man in the middle (section 6.5). This
 * driver does not perform it: it only exposes the X.509 certificate,
 * without validating it (chain validation is up to the application),
 * and that validation would not authenticate the chip data either.
 * The channel therefore keeps the PIN from a passive eavesdropper on
 * the contactless link, but an active attacker between reader and card
 * could substitute its own EF.Int.Kpub and DH values and still
 * complete the handshake.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#if defined(ENABLE_OPENSSL) && defined(ENABLE_SM)

#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "internal.h"

#include "asn1.h"
#include "cards.h"
#include "cie.h"
#include "iasecc-sdo.h"
#include "pkcs15.h"
#include "sm/sm-iso.h"

#define CIE_BUF_SIZE 1024
#define CIE_EXTCV_BYTES 256 /* SDO ExtCV.Kpub, Annex A */

/* Plain commands may carry a full short APDU, protected ones leave room for
 * padding and the SM data objects. */
#define CIE_PLAIN_SEND 255
#define CIE_SM_SEND    0xE7
/* Larger protected responses do not fit the card's short APDU buffer. */
#define CIE_MAX_READ 128

/* Card data cached by the handshake (DH parameters, DAPP and external
 * authentication keys) plus state that survives across operations. */
struct cie_priv {
	int family;
	int reader_reset;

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

	unsigned char ext_mod[CIE_EXTCV_BYTES];
	unsigned char ext_chr[64];
	size_t ext_chr_len;
	unsigned char ext_cha[64];

	sc_security_env_t sec_env;
	int sec_env_valid;
};

/* Private data of the ISO secure messaging context. */
struct cie_sm {
	unsigned char enc[16];
	unsigned char mac[16];
	unsigned char ssc[8];
	int in_transmit; /* a protected APDU is being exchanged */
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

static const u8 cie_ext_auth_priv_exp[CIE_EXTCV_BYTES] = {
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

static const u8 cie_aid[] = CIE_AID;
static const u8 cie_ias_aid[] = CIE_IAS_AID;
static const u8 cie_term_pubexp[] = {0x00, 0x01, 0x00, 0x01};
static const u8 cie_sn_ifd[] = {0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
/* Terminal CHR: four zero bytes followed by SN.IFD. */
static const u8 cie_term_chr[] = {0x00, 0x00, 0x00, 0x00, 0x20, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
static const u8 cie_dapp_oid[] = {0x2A, 0x81, 0x22, 0xF4, 0x2A, 0x02, 0x04, 0x01, 0x04};
/* Fixed part of the MANAGE SECURITY ENVIRONMENT templates. */
static const u8 cie_mse_verify[] = {0x80, 0x01, 0x9B, 0x83, 0x01, CIE_DH_KEY_REF};
static const u8 cie_mse_ext_auth[] = {0x80, 0x01, 0x41, 0x83, 0x01, CIE_EXT_AUTH_KEY_REF};
static const u8 cie_mse_challenge[] = {0x83, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x20,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
static const u8 cie_mse_internal_auth[] = {0x84, 0x01, CIE_INT_AUTH_KEY_REF, 0x80, 0x01, 0x9B};
static const u8 cie_mse_sign[] = {0x80, 0x01, 0x02, 0x84, 0x01, CIE_SIGN_KEY_REF};

static struct sc_card_operations cie_ops;
static struct sc_card_driver cie_drv = {
		"CIE 3.0",
		"cie",
		&cie_ops,
		NULL, 0, NULL};

/* --- Cryptographic primitives -------------------------------------- */

static int
cie_sha256(sc_context_t *ctx, const unsigned char *in, size_t inlen,
		unsigned char out[32])
{
	EVP_MD *md = sc_evp_md(ctx, "SHA256");
	unsigned int outlen = 0;
	int rv = SC_ERROR_INTERNAL;

	if (md && EVP_Digest(in, inlen, out, &outlen, md, NULL) == 1 && outlen == 32)
		rv = SC_SUCCESS;
	sc_evp_md_free(md);
	return rv;
}

/* Triple DES in CBC mode with a zero IV and no padding. */
static int
cie_3des_cbc(sc_context_t *ctx, const unsigned char key[16],
		const unsigned char *in, size_t len, unsigned char *out, int enc)
{
	EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
	EVP_CIPHER *cipher = sc_evp_cipher(ctx, "DES-EDE-CBC");
	unsigned char iv[8] = {0};
	int outl = 0, tmplen = 0;
	int rv = SC_ERROR_INTERNAL;

	if (len % 8 != 0 || len > INT_MAX)
		rv = SC_ERROR_INVALID_ARGUMENTS;
	else if (cctx && cipher &&
			EVP_CipherInit_ex(cctx, cipher, NULL, key, iv, enc) == 1 &&
			EVP_CIPHER_CTX_set_padding(cctx, 0) == 1 &&
			EVP_CipherUpdate(cctx, out, &outl, in, (int)len) == 1 &&
			EVP_CipherFinal_ex(cctx, out + outl, &tmplen) == 1 &&
			(size_t)(outl + tmplen) == len)
		rv = SC_SUCCESS;
	sc_evp_cipher_free(cipher);
	EVP_CIPHER_CTX_free(cctx);
	return rv;
}

/* ISO 9797-1 MAC algorithm 3 (retail MAC). The caller pads the input. */
static int
cie_mac(sc_context_t *ctx, const unsigned char key[16],
		const unsigned char *in, size_t len, unsigned char out[8])
{
	EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
	EVP_CIPHER *cbc3 = sc_evp_cipher(ctx, "DES-EDE3-CBC");
	unsigned char iv[8] = {0}, cbcbuf[512], k[24];
	int outl = 0, tmplen = 0;
	int rv = SC_ERROR_INTERNAL;

	if (len < 8 || len % 8 != 0 || len > sizeof(cbcbuf) || !cctx || !cbc3) {
		rv = SC_ERROR_INVALID_ARGUMENTS;
		goto done;
	}
	/* Single-DES CBC with K1 over all but the last block, done as 3DES
	 * with K1|K1|K1: plain DES-CBC would need the OpenSSL 3 legacy
	 * provider (as in sm-common's DES_cbc_cksum_3des_emv96). */
	if (len > 8) {
		memcpy(k, key, 8);
		memcpy(k + 8, key, 8);
		memcpy(k + 16, key, 8);
		if (EVP_EncryptInit_ex(cctx, cbc3, NULL, k, iv) != 1 ||
				EVP_CIPHER_CTX_set_padding(cctx, 0) != 1 ||
				EVP_EncryptUpdate(cctx, cbcbuf, &outl, in, (int)(len - 8)) != 1 ||
				EVP_EncryptFinal_ex(cctx, cbcbuf + outl, &tmplen) != 1 ||
				outl + tmplen != (int)(len - 8))
			goto done;
		memcpy(iv, cbcbuf + outl - 8, 8);
	}
	/* ... then 3DES with K1|K2|K1 over the last block. */
	memcpy(k, key, 16);
	memcpy(k + 16, key, 8);
	if (EVP_EncryptInit_ex(cctx, cbc3, NULL, k, iv) == 1 &&
			EVP_CIPHER_CTX_set_padding(cctx, 0) == 1 &&
			EVP_EncryptUpdate(cctx, out, &outl, in + len - 8, 8) == 1 &&
			EVP_EncryptFinal_ex(cctx, out + outl, &tmplen) == 1 &&
			outl + tmplen == 8)
		rv = SC_SUCCESS;
done:
	sc_mem_clear(k, sizeof(k));
	sc_evp_cipher_free(cbc3);
	EVP_CIPHER_CTX_free(cctx);
	return rv;
}

/* Raw RSA or DH exponentiation, big-endian in and out, out padded to modlen. */
static int
cie_mod_exp(const unsigned char *mod, size_t modlen,
		const unsigned char *exp, size_t explen,
		const unsigned char *in, size_t inlen,
		unsigned char *out, size_t *outlen)
{
	BN_CTX *bnctx;
	BIGNUM *n, *e, *x, *y;
	int rv = SC_ERROR_INTERNAL;

	if (!mod || !exp || !in || !out || !outlen || modlen == 0 ||
			modlen > CIE_MAX_RSA_BYTES || explen == 0 || explen > INT_MAX ||
			inlen > INT_MAX)
		return SC_ERROR_INVALID_ARGUMENTS;
	if (*outlen < modlen)
		return SC_ERROR_BUFFER_TOO_SMALL;

	bnctx = BN_CTX_new();
	n = BN_bin2bn(mod, (int)modlen, NULL);
	e = BN_bin2bn(exp, (int)explen, NULL);
	x = BN_bin2bn(in, (int)inlen, NULL);
	y = BN_new();
	if (bnctx && n && e && x && y && BN_cmp(x, n) < 0) {
		BN_set_flags(e, BN_FLG_CONSTTIME);
		if (BN_mod_exp(y, x, e, n, bnctx) == 1 &&
				BN_bn2binpad(y, out, (int)modlen) == (int)modlen) {
			*outlen = modlen;
			rv = SC_SUCCESS;
		}
	}
	BN_free(n);
	BN_clear_free(e);
	BN_free(x);
	BN_clear_free(y);
	BN_CTX_free(bnctx);
	return rv;
}

/*
 * ISO/IEC 9796-2 lets the signer return either s or n - s, whichever is
 * smaller. For an odd public exponent (n - s)^e = n - s^e (mod n), so the
 * recovered block may be the complement of the expected one. Replace
 * "val" (modlen bytes, big-endian) with mod - val. This applies the
 * complement after exponentiation; cwa14890.c (cwa_verify_internal_auth)
 * complements the signature first and exponentiates again.
 */
static int
cie_complement(const unsigned char *mod, size_t modlen,
		unsigned char *val)
{
	BIGNUM *n = BN_bin2bn(mod, (int)modlen, NULL);
	BIGNUM *v = BN_bin2bn(val, (int)modlen, NULL);
	int rv = SC_ERROR_INTERNAL;

	if (n && v && BN_sub(v, n, v) == 1 && !BN_is_negative(v) &&
			BN_bn2binpad(v, val, (int)modlen) == (int)modlen)
		rv = SC_SUCCESS;
	BN_free(n);
	BN_free(v);
	return rv;
}

/* --- TLV helpers ---------------------------------------------------- */

/*
 * Depth-first search for a BER-TLV tag. sc_asn1_read_tag() validates the
 * header and the length; the search recurses because GET DATA nests the
 * parameters inside several constructed templates.
 */
static int
cie_tlv_find(const u8 *buf, size_t len, unsigned int tag, int depth,
		const u8 **val, size_t *vallen)
{
	const u8 *p = buf, *end = buf + len;

	while (depth < 8 && p < end) {
		const u8 *hdr = p, *lenpos;
		unsigned int cla = 0, t = 0;
		size_t tl = 0, mask = 0xFF00;

		if (sc_asn1_read_tag(&p, (size_t)(end - hdr), &cla, &t, &tl) != SC_SUCCESS ||
				p == NULL)
			return 0;
		/* sc_asn1_read_tag() reads the indefinite length 0x80 as zero,
		 * while the card always uses the definite form. Skip a
		 * high-tag-number marker to find the length octet. */
		lenpos = hdr + 1;
		if ((*hdr & SC_ASN1_TAG_PRIMITIVE) == SC_ASN1_TAG_PRIMITIVE) {
			do
				lenpos++;
			while (lenpos < p && (lenpos[-1] & 0x80));
		}
		if (lenpos >= p || *lenpos == 0x80)
			return 0;
		while (t & mask) {
			cla <<= 8;
			mask <<= 8;
		}
		if ((t | cla) == tag) {
			*val = p;
			*vallen = tl;
			return 1;
		}
		if ((*hdr & SC_ASN1_TAG_CONSTRUCTED) &&
				cie_tlv_find(p, tl, tag, depth + 1, val, vallen))
			return 1;
		p += tl;
	}
	return 0;
}

/* Append one DER TLV. */
static int
cie_tlv_put(unsigned char *buf, size_t *pos, size_t cap,
		unsigned int tag, const unsigned char *val, size_t len)
{
	u8 *p;
	int rv;

	if (*pos > cap)
		return SC_ERROR_BUFFER_TOO_SMALL;
	p = buf + *pos;
	rv = sc_asn1_put_tag(tag, val, len, p, cap - *pos, &p);
	if (rv != 0)
		return rv < 0 ? rv : SC_ERROR_BUFFER_TOO_SMALL;
	*pos = (size_t)(p - buf);
	return SC_SUCCESS;
}

static int
cie_copy_tag(const u8 *buf, size_t len, unsigned int tag,
		u8 *out, size_t cap, size_t *outlen)
{
	const u8 *val;
	size_t vallen;

	if (!cie_tlv_find(buf, len, tag, 0, &val, &vallen) || vallen == 0 || vallen > cap)
		return SC_ERROR_INVALID_DATA;
	memcpy(out, val, vallen);
	*outlen = vallen;
	return SC_SUCCESS;
}

/* --- APDU transport ------------------------------------------------- */

static int
cie_sm_active(sc_card_t *card)
{
	return card->sm_ctx.sm_mode == SM_MODE_TRANSMIT &&
	       card->sm_ctx.info.cmd_data != NULL;
}

static struct cie_sm *
cie_sm_data(sc_card_t *card)
{
	struct iso_sm_ctx *ctx = card->sm_ctx.info.cmd_data;

	return ctx ? ctx->priv_data : NULL;
}

/* Pass as le to send no Le byte (case 1 or 3 APDU). Le 0 asks for up to 256. */
#define CIE_NO_LE (-1)

/*
 * Send a short APDU through the generic transmit path, so that secure
 * messaging is applied transparently while the channel is open. Data longer
 * than max_send_size uses command chaining. With CIE_NO_LE the APDU has no Le;
 * a non-negative le needs a response buffer. Returns the result of
 * sc_check_sw() and optionally the raw status word.
 */
static int
cie_apdu(sc_card_t *card, u8 ins, u8 p1, u8 p2,
		const u8 *data, size_t datalen, int le,
		u8 *resp, size_t *resplen, unsigned int *sw)
{
	struct sc_apdu apdu;
	int cse, rv;

	/* INTERNAL AUTHENTICATE returns data without a command Le. */
	if (datalen)
		cse = le >= 0 ? SC_APDU_CASE_4_SHORT : SC_APDU_CASE_3_SHORT;
	else
		cse = le >= 0 ? SC_APDU_CASE_2_SHORT : SC_APDU_CASE_1;
	sc_format_apdu(card, &apdu, cse, ins, p1, p2);
	apdu.data = data;
	apdu.datalen = apdu.lc = datalen;
	apdu.resp = resp;
	apdu.resplen = resp ? *resplen : 0;
	apdu.le = le > 0 ? (size_t)le : 0;
	if (datalen > sc_get_max_send_size(card))
		apdu.flags |= SC_APDU_FLAGS_CHAINING;

	rv = sc_transmit_apdu(card, &apdu);
	if (rv < 0)
		return rv;
	if (resplen)
		*resplen = apdu.resplen;
	if (sw)
		*sw = ((unsigned int)apdu.sw1 << 8) | apdu.sw2;
	return sc_check_sw(card, apdu.sw1, apdu.sw2);
}

/*
 * Follow IAS::getResp_SM() in the official CIE middleware: SW 6100
 * requires CLA 0x0C for a protected response, other 61xx use CLA 0x00.
 * OpenSC maps SW 6100 to count == 256 (apdu.c), and sc_sm_single_transmit()
 * temporarily disables SM while sending the wrapped APDU and collecting
 * its response, so in_transmit preserves that context here.
 */
static int
cie_get_response(sc_card_t *card, size_t *count, u8 *buf)
{
	struct cie_sm *sm = cie_sm_data(card);
	struct sc_apdu apdu = {0};
	size_t rlen = MIN(*count, sc_get_max_recv_size(card));
	int r;

	sc_format_apdu(card, &apdu, SC_APDU_CASE_2, 0xC0, 0x00, 0x00);
	if (sm && sm->in_transmit && *count == 256)
		apdu.cla = 0x0C;
	apdu.le = rlen;
	apdu.resplen = rlen;
	apdu.resp = buf;
	apdu.flags |= SC_APDU_FLAGS_NO_GET_RESP;

	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
	*count = apdu.resplen;
	if (apdu.resplen == 0)
		return sc_check_sw(card, apdu.sw1, apdu.sw2);
	if (apdu.sw1 == 0x61)
		return apdu.sw2 == 0 ? 256 : apdu.sw2;
	if (apdu.sw1 == 0x90 || (apdu.sw1 == 0x62 && apdu.sw2 == 0x82))
		return 0;
	return sc_check_sw(card, apdu.sw1, apdu.sw2);
}

/* The FCI is requested in every case: the card returns it even inside a
 * protected SELECT, and sm-iso sizes the response buffer from the expected
 * length. Asking for nothing would truncate the cryptogram. */
static int
cie_select(sc_card_t *card, u8 p1, u8 p2, const u8 *data, size_t datalen)
{
	u8 fci[256];
	size_t n = sizeof(fci);

	return cie_apdu(card, 0xA4, p1, p2, data, datalen, 0, fci, &n, NULL);
}

static int
cie_select_fid(sc_card_t *card, unsigned int fid)
{
	u8 f[2] = {(u8)(fid >> 8), (u8)fid};

	return cie_select(card, 0x02, 0x04, f, sizeof(f));
}

/*
 * The Gemalto and STMicro generations start from the IAS applet, the NXP and
 * ITJ4 ones from the MF.  Try the expected entry point, then the other one.
 */
static int
cie_select_mgmt(sc_card_t *card, int family)
{
	int ias_first = family == CIE_FAMILY_GEMALTO || family == CIE_FAMILY_STM;

	if (ias_first && cie_select(card, 0x04, 0x0C, cie_ias_aid, sizeof(cie_ias_aid)) == SC_SUCCESS)
		return SC_SUCCESS;
	if (cie_select(card, 0x00, 0x00, NULL, 0) == SC_SUCCESS)
		return SC_SUCCESS;
	return ias_first ? SC_ERROR_CARD_CMD_FAILED
			 : cie_select(card, 0x04, 0x0C, cie_ias_aid, sizeof(cie_ias_aid));
}

/* Select and read a whole transparent EF with the ISO READ BINARY. */
static int
cie_read_ef(sc_card_t *card, unsigned int fid, u8 *buf, size_t cap, size_t *outlen)
{
	size_t off = 0;
	int rv = cie_select_fid(card, fid);

	if (rv < 0)
		return rv;
	while (off < cap) {
		size_t n = MIN(cap - off, (size_t)CIE_MAX_READ);

		rv = sc_get_iso7816_driver()->ops->read_binary(card, (unsigned int)off,
				buf + off, n, NULL);
		if (rv < 0)
			return rv;
		off += (size_t)rv;
		if ((size_t)rv < n)
			break;
	}
	*outlen = off;
	if (off == 0)
		return SC_ERROR_INVALID_DATA;
	/* A full buffer leaves it open whether the file ends here. */
	return off < cap ? SC_SUCCESS : SC_ERROR_BUFFER_TOO_SMALL;
}

static int
cie_get_data(sc_card_t *card, const u8 *req, size_t reqlen,
		u8 *out, size_t cap, size_t *outlen)
{
	size_t n = cap;
	int rv = cie_apdu(card, 0xCB, 0x3F, 0xFF, req, reqlen, 256, out, &n, NULL);

	if (rv == SC_SUCCESS)
		*outlen = n;
	return rv;
}

/* --- Secure messaging callbacks for src/sm/sm-iso.c ----------------- */

static void
cie_ssc_increment(unsigned char ssc[8])
{
	int i;

	for (i = 7; i >= 0 && ++ssc[i] == 0; i--)
		;
}

/* MAC over SSC || data; data is already padded by the framework. */
static int
cie_sm_compute_mac(sc_card_t *card, const struct iso_sm_ctx *ctx,
		const u8 *data, size_t len, u8 mac[8])
{
	struct cie_sm *sm = ctx->priv_data;
	u8 buf[512];

	if (len > sizeof(buf) - 8)
		return SC_ERROR_BUFFER_TOO_SMALL;
	memcpy(buf, sm->ssc, 8);
	memcpy(buf + 8, data, len);
	return cie_mac(card->ctx, sm->mac, buf, len + 8, mac);
}

static int
cie_sm_authenticate(sc_card_t *card, const struct iso_sm_ctx *ctx,
		const u8 *data, size_t datalen, u8 **outdata)
{
	u8 *mac = malloc(8);
	int rv;

	if (!mac)
		return SC_ERROR_OUT_OF_MEMORY;
	rv = cie_sm_compute_mac(card, ctx, data, datalen, mac);
	if (rv != SC_SUCCESS) {
		free(mac);
		return rv;
	}
	*outdata = mac;
	return 8;
}

static int
cie_sm_verify_authentication(sc_card_t *card, const struct iso_sm_ctx *ctx,
		const u8 *mac, size_t maclen, const u8 *macdata, size_t macdatalen)
{
	u8 expected[8];
	int rv = cie_sm_compute_mac(card, ctx, macdata, macdatalen, expected);

	if (rv != SC_SUCCESS)
		return rv;
	if (maclen != 8 || CRYPTO_memcmp(expected, mac, 8) != 0)
		return SC_ERROR_SM_AUTHENTICATION_FAILED;
	return SC_SUCCESS;
}

static int
cie_sm_crypt(sc_card_t *card, const struct iso_sm_ctx *ctx,
		const u8 *in, size_t len, u8 **out, int enc)
{
	struct cie_sm *sm = ctx->priv_data;
	u8 *buf = malloc(len ? len : 1);
	int rv;

	if (!buf)
		return SC_ERROR_OUT_OF_MEMORY;
	rv = cie_3des_cbc(card->ctx, sm->enc, in, len, buf, enc);
	if (rv != SC_SUCCESS) {
		free(buf);
		return rv;
	}
	*out = buf;
	return (int)len;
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

/* The SSC advances once for the command and once for the response. */
static int
cie_sm_pre_transmit(sc_card_t *card, const struct iso_sm_ctx *ctx, sc_apdu_t *apdu)
{
	struct cie_sm *sm = ctx->priv_data;

	(void)card;
	(void)apdu;
	cie_ssc_increment(sm->ssc);
	sm->in_transmit = 1;
	return SC_SUCCESS;
}

static int
cie_sm_post_transmit(sc_card_t *card, const struct iso_sm_ctx *ctx, sc_apdu_t *sm_apdu)
{
	struct cie_sm *sm = ctx->priv_data;

	(void)card;
	(void)sm_apdu;
	cie_ssc_increment(sm->ssc);
	sm->in_transmit = 0;
	return SC_SUCCESS;
}

static void
cie_sm_clear_free(const struct iso_sm_ctx *ctx)
{
	if (ctx->priv_data) {
		sc_mem_clear(ctx->priv_data, sizeof(struct cie_sm));
		free(ctx->priv_data);
	}
}

/* On success iso_sm_start() owns ctx and its priv_data; on failure they
 * are still ours to clear. */
static int
cie_sm_start(sc_card_t *card, const u8 enc[16], const u8 mac[16])
{
	struct iso_sm_ctx *ctx = iso_sm_ctx_create();
	struct cie_sm *sm = calloc(1, sizeof(*sm));
	int rv;

	if (!ctx || !sm) {
		free(sm);
		iso_sm_ctx_clear_free(ctx);
		return SC_ERROR_OUT_OF_MEMORY;
	}
	memcpy(sm->enc, enc, 16);
	memcpy(sm->mac, mac, 16);
	sm->ssc[7] = 1;
	ctx->priv_data = sm;
	ctx->padding_indicator = SM_ISO_PADDING;
	ctx->block_length = 8;
	ctx->authenticate = cie_sm_authenticate;
	ctx->verify_authentication = cie_sm_verify_authentication;
	ctx->encrypt = cie_sm_encrypt;
	ctx->decrypt = cie_sm_decrypt;
	ctx->pre_transmit = cie_sm_pre_transmit;
	ctx->post_transmit = cie_sm_post_transmit;
	ctx->clear_free = cie_sm_clear_free;

	rv = iso_sm_start(card, ctx);
	if (rv < 0)
		iso_sm_ctx_clear_free(ctx);
	else
		card->max_send_size = CIE_SM_SEND;
	return rv;
}

/* Drop the SM session locally; resetting the card and re-establishing
 * SM is left to the caller (e.g. cie_logout()). */
static void
cie_session_stop(sc_card_t *card)
{
	sc_sm_stop(card);
	card->max_send_size = CIE_PLAIN_SEND;
	if (DRVDATA(card)) {
		DRVDATA(card)->sec_env_valid = 0;
		DRVDATA(card)->reader_reset = 0;
	}
}

/* --- Handshake: DH key agreement and DAPP --------------------------- */

static int
cie_read_dapp_pubkey(sc_card_t *card, struct cie_priv *priv)
{
	u8 der[CIE_BUF_SIZE];
	size_t derlen = 0;
	struct sc_pkcs15_pubkey_rsa rsa;
	int rv;

	rv = cie_read_ef(card, CIE_FID_INT_KPUB, der, sizeof(der), &derlen);
	if (rv != SC_SUCCESS)
		return rv;
	memset(&rsa, 0, sizeof(rsa));
	rv = sc_pkcs15_decode_pubkey_rsa(card->ctx, &rsa, der, derlen);
	if (rv != SC_SUCCESS)
		return rv;
	if (rsa.modulus.len < 64 || rsa.modulus.len > sizeof(priv->dapp_mod) ||
			rsa.exponent.len == 0 || rsa.exponent.len > sizeof(priv->dapp_exp)) {
		rv = SC_ERROR_INVALID_DATA;
	} else {
		memcpy(priv->dapp_mod, rsa.modulus.data, rsa.modulus.len);
		priv->dapp_mod_len = rsa.modulus.len;
		memcpy(priv->dapp_exp, rsa.exponent.data, rsa.exponent.len);
		priv->dapp_exp_len = rsa.exponent.len;
	}
	free(rsa.modulus.data);
	free(rsa.exponent.data);
	return rv;
}

/* Fetch one DH parameter with the tag-selective GET DATA template. */
static int
cie_get_dh_param(sc_card_t *card, unsigned int tag,
		u8 *out, size_t cap, size_t *outlen)
{
	u8 req[] = {0x4D, 0x0A, 0x70, 0x08, 0xBF, 0xA1, 0x01, 0x04,
			0xA3, 0x02, 0x97, 0x00};
	u8 resp[CIE_BUF_SIZE];
	size_t resplen = 0;
	int rv;

	req[10] = (u8)tag;
	rv = cie_get_data(card, req, sizeof(req), resp, sizeof(resp), &resplen);
	if (rv == SC_SUCCESS)
		rv = cie_copy_tag(resp, resplen, tag, out, cap, outlen);
	return rv;
}

static int
cie_init_dh_param(sc_card_t *card, struct cie_priv *priv)
{
	const u8 req_gemalto[] = {0x4D, 0x08, 0x70, 0x06, 0xBF, 0xA1, 0x01,
			0x02, 0xA3, 0x80};
	u8 resp[CIE_BUF_SIZE];
	size_t resplen = 0;
	int rv;

	/* Gemalto returns all three values at once; the others one by one. */
	if (priv->family == CIE_FAMILY_GEMALTO &&
			cie_get_data(card, req_gemalto, sizeof(req_gemalto), resp,
					sizeof(resp), &resplen) == SC_SUCCESS &&
			cie_copy_tag(resp, resplen, 0x97, priv->dh_g, sizeof(priv->dh_g),
					&priv->dh_g_len) == SC_SUCCESS &&
			cie_copy_tag(resp, resplen, 0x98, priv->dh_p, sizeof(priv->dh_p),
					&priv->dh_p_len) == SC_SUCCESS &&
			cie_copy_tag(resp, resplen, 0x99, priv->dh_q, sizeof(priv->dh_q),
					&priv->dh_q_len) == SC_SUCCESS)
		return SC_SUCCESS;

	rv = cie_get_dh_param(card, 0x97, priv->dh_g, sizeof(priv->dh_g),
			&priv->dh_g_len);
	if (rv == SC_SUCCESS)
		rv = cie_get_dh_param(card, 0x98, priv->dh_p, sizeof(priv->dh_p),
				&priv->dh_p_len);
	if (rv == SC_SUCCESS)
		rv = cie_get_dh_param(card, 0x99, priv->dh_q, sizeof(priv->dh_q),
				&priv->dh_q_len);
	return rv;
}

static int
cie_init_ext_auth(sc_card_t *card, struct cie_priv *priv)
{
	const u8 req[] = {0x4D, 0x09, 0x70, 0x07, 0xBF, 0xA0, 0x04, 0x03,
			0x7F, 0x49, 0x80};
	u8 resp[CIE_BUF_SIZE];
	const u8 *exp;
	size_t resplen = 0, modlen, explen, chalen;
	int rv;

	rv = cie_get_data(card, req, sizeof(req), resp, sizeof(resp), &resplen);
	if (rv != SC_SUCCESS)
		return rv;
	rv = cie_copy_tag(resp, resplen, 0x81, priv->ext_mod, sizeof(priv->ext_mod), &modlen);
	if (rv != SC_SUCCESS || modlen != sizeof(priv->ext_mod))
		return SC_ERROR_INVALID_DATA;
	/* Cert.TS uses the private exponent. Check the public field without caching it. */
	if (!cie_tlv_find(resp, resplen, 0x82, 0, &exp, &explen) ||
			explen == 0 || explen > CIE_MAX_RSA_BYTES)
		return SC_ERROR_INVALID_DATA;
	rv = cie_copy_tag(resp, resplen, 0x5F20, priv->ext_chr, sizeof(priv->ext_chr),
			&priv->ext_chr_len);
	if (rv == SC_SUCCESS)
		rv = cie_copy_tag(resp, resplen, 0x5F4C, priv->ext_cha, sizeof(priv->ext_cha),
				&chalen);
	if (rv != SC_SUCCESS)
		return rv;
	if (priv->ext_chr_len < 4 || chalen < 6)
		return SC_ERROR_INVALID_DATA;
	return SC_SUCCESS;
}

/*
 * Reject the shared secrets a third party can force: 0, 1 and p-1.
 * The value is big-endian and padded to the modulus length.
 */
static int
cie_secret_is_degenerate(const u8 *secret, size_t len,
		const u8 *p, size_t plen)
{
	size_t i;
	int borrow = 1;

	/* 0 and 1: big-endian, so only the last byte may be non-zero. */
	for (i = 0; i + 1 < len && secret[i] == 0; i++)
		;
	if (i + 1 == len && secret[i] <= 1)
		return 1;

	if (len != plen)
		return 0;
	/* p-1: compare with p minus one, propagating the borrow. */
	for (i = len; i-- > 0;) {
		unsigned int v = p[i] - (unsigned int)borrow;

		borrow = p[i] < borrow;
		if (secret[i] != (u8)v)
			return 0;
	}
	return 1;
}

/*
 * Session keys from the shared secret ZZ. Section 6.10.2 only says that a 3DES
 * key is derived from ZZ. The derivation itself, SHA-256 of ZZ and a four-byte
 * big-endian counter (1 for the encryption key, 2 for the MAC key), follows
 * IAS::DAPP in the middleware. cie_sm_start() keeps the first 16 bytes of each.
 */
static int
cie_derive_keys(sc_context_t *ctx, const u8 *secret, size_t len, u8 enc[32], u8 mac[32])
{
	u8 in[CIE_MAX_RSA_BYTES + 4];
	int rv;

	if (len > CIE_MAX_RSA_BYTES)
		return SC_ERROR_INVALID_ARGUMENTS;
	memcpy(in, secret, len);
	memset(in + len, 0, 4);
	in[len + 3] = 0x01;
	rv = cie_sha256(ctx, in, len + 4, enc);
	in[len + 3] = 0x02;
	if (rv == SC_SUCCESS)
		rv = cie_sha256(ctx, in, len + 4, mac);
	sc_mem_clear(in, sizeof(in));
	return rv;
}

static int
cie_dh_exchange(sc_card_t *card, struct cie_priv *priv)
{
	BIGNUM *q = BN_bin2bn(priv->dh_q, (int)priv->dh_q_len, NULL);
	BIGNUM *x = BN_new();
	u8 priv_exp[CIE_MAX_RSA_BYTES], secret[CIE_MAX_RSA_BYTES];
	u8 mse[CIE_MAX_RSA_BYTES + 32], resp[CIE_BUF_SIZE];
	u8 enc[32], mac[32];
	size_t secret_len = sizeof(secret), mselen = 0, resplen = 0;
	int rv;

	if (!q || !x) {
		rv = SC_ERROR_OUT_OF_MEMORY;
		goto done;
	}
	/* Without this a zero-length range never yields an odd exponent. */
	if (BN_cmp(q, BN_value_one()) <= 0) {
		rv = SC_ERROR_INVALID_DATA;
		goto done;
	}
	do {
		if (BN_rand_range(x, q) != 1) {
			rv = SC_ERROR_SM_RAND_FAILED;
			goto done;
		}
	} while (!BN_is_odd(x)); /* Same parity as the IAS middleware. */
	if (BN_bn2binpad(x, priv_exp, (int)priv->dh_q_len) != (int)priv->dh_q_len) {
		rv = SC_ERROR_INTERNAL;
		goto done;
	}

	priv->dh_pub_len = sizeof(priv->dh_pub);
	rv = cie_mod_exp(priv->dh_p, priv->dh_p_len, priv_exp, priv->dh_q_len,
			priv->dh_g, priv->dh_g_len, priv->dh_pub, &priv->dh_pub_len);
	if (rv != SC_SUCCESS)
		goto done;

	memcpy(mse, cie_mse_verify, sizeof(cie_mse_verify));
	mselen = sizeof(cie_mse_verify);
	rv = cie_tlv_put(mse, &mselen, sizeof(mse), 0x91, priv->dh_pub,
			priv->dh_pub_len);
	if (rv == SC_SUCCESS)
		rv = cie_apdu(card, 0x22, 0x41, 0xA6, mse, mselen, CIE_NO_LE, NULL, NULL, NULL);
	if (rv != SC_SUCCESS)
		goto done;

	rv = cie_get_data(card, (const u8 *)"\x4D\x04\xA6\x02\x91\x00", 6, resp,
			sizeof(resp), &resplen);
	if (rv == SC_SUCCESS)
		rv = cie_copy_tag(resp, resplen, 0x91, priv->dh_icc_pub,
				sizeof(priv->dh_icc_pub), &priv->dh_icc_pub_len);
	if (rv == SC_SUCCESS)
		rv = cie_mod_exp(priv->dh_p, priv->dh_p_len, priv_exp, priv->dh_q_len,
				priv->dh_icc_pub, priv->dh_icc_pub_len, secret, &secret_len);
	if (rv != SC_SUCCESS)
		goto done;
	/* Public values 0, 1 and p-1 give a shared secret a third party knows. */
	if (cie_secret_is_degenerate(secret, secret_len, priv->dh_p, priv->dh_p_len)) {
		rv = SC_ERROR_INVALID_DATA;
		goto done;
	}

	rv = cie_derive_keys(card->ctx, secret, secret_len, enc, mac);
	if (rv == SC_SUCCESS)
		rv = cie_sm_start(card, enc, mac);
done:
	BN_free(q);
	BN_clear_free(x);
	sc_mem_clear(priv_exp, sizeof(priv_exp));
	sc_mem_clear(secret, sizeof(secret));
	sc_mem_clear(enc, sizeof(enc));
	sc_mem_clear(mac, sizeof(mac));
	return rv;
}

/* Append data to a buffer and return the new end offset. The caller must
 * guarantee that the buffer has room for pos + len bytes. */
static size_t
cie_append(u8 *buf, size_t pos, const void *data, size_t len)
{
	memcpy(buf + pos, data, len);
	return pos + len;
}

/*
 * Device authentication with privacy protection, sections 6.10.3 and 6.10.4.
 *
 * External authentication, terminal to card: the terminal presents a
 * certificate for PuK.TS, signed with the published PrK.CV that matches the
 * ExtCV key stored in the chip, then proves possession of PrK.TS by signing
 *   6A | PRND | h(PRND | PuK.IFD | SN.IFD | RND.ICC | PuK.ICC | g | p | q) | BC
 * Internal authentication, card to terminal: INTERNAL AUTHENTICATE returns
 *   6A | PRND | h(PRND | PuK.ICC | SN.ICC | RND.IFD | PuK.IFD | g | p | q) | BC
 * signed with INT.PrK, which the terminal checks with the key from
 * EF.Int.Kpub. The specification names the hash only as h; the cards expect
 * SHA-256. Both signatures cover the DH public values and domain parameters,
 * which ties them to the key agreement that just took place.
 */

/* h(prnd | pub_a | sn | rnd | pub_b | g | p | q). At most six fields of
 * CIE_MAX_RSA_BYTES (prnd, both public values, g, p, q) plus sn and rnd
 * (8 bytes each): 6 * 512 + 16 = 3088 bytes, fitting the input below. */
static int
cie_dapp_hash(sc_card_t *card, const struct cie_priv *priv,
		const u8 *prnd, size_t prndlen,
		const u8 *pub_a, size_t pub_a_len,
		const u8 *sn, const u8 *rnd,
		const u8 *pub_b, size_t pub_b_len, u8 hash[32])
{
	u8 in[4096];
	size_t n = 0;
	int rv;

	n = cie_append(in, n, prnd, prndlen);
	n = cie_append(in, n, pub_a, pub_a_len);
	n = cie_append(in, n, sn, 8);
	n = cie_append(in, n, rnd, 8);
	n = cie_append(in, n, pub_b, pub_b_len);
	n = cie_append(in, n, priv->dh_g, priv->dh_g_len);
	n = cie_append(in, n, priv->dh_p, priv->dh_p_len);
	n = cie_append(in, n, priv->dh_q, priv->dh_q_len);
	rv = cie_sha256(card->ctx, in, n, hash);
	sc_mem_clear(in, sizeof(in));
	return rv;
}

/* RSA private operation on 6A | pad | hash | BC. */
static int
cie_sign_frame(const u8 *mod, size_t modlen, const u8 *exp, size_t explen,
		const u8 *pad, size_t padlen, const u8 hash[32],
		u8 *sig, size_t *siglen)
{
	u8 frame[CIE_MAX_RSA_BYTES];
	size_t n = 0;
	int rv;

	if (padlen + 34 > sizeof(frame))
		return SC_ERROR_INVALID_ARGUMENTS;
	frame[n++] = 0x6A;
	memcpy(frame + n, pad, padlen);
	n += padlen;
	memcpy(frame + n, hash, 32);
	n += 32;
	frame[n++] = 0xBC;
	rv = cie_mod_exp(mod, modlen, exp, explen, frame, n, sig, siglen);
	sc_mem_clear(frame, sizeof(frame));
	return rv;
}

/*
 * Terminal certificate for PuK.TS (section 6.10.3, step 2). The part of the
 * body that does not fit in the signature block is carried in tag 5F38.
 */
static int
cie_terminal_cert(sc_card_t *card, const struct cie_priv *priv,
		u8 *cert, size_t cap, size_t *certlen)
{
	u8 body[CIE_BUF_SIZE], inner[CIE_BUF_SIZE], cha[7], digest[32];
	u8 sig[CIE_EXTCV_BYTES];
	size_t bodylen = 0, innerlen = 0, siglen = sizeof(sig);
	const size_t cut = sizeof(sig) - 34;
	int rv;

	/* CHA: the card AID and the terminal role. */
	memcpy(cha, priv->ext_cha, 6);
	cha[6] = 0x01;
	body[bodylen++] = 0x8A;
	bodylen = cie_append(body, bodylen, priv->ext_chr + 4, priv->ext_chr_len - 4);
	bodylen = cie_append(body, bodylen, cie_term_chr, sizeof(cie_term_chr));
	bodylen = cie_append(body, bodylen, cha, sizeof(cha));
	bodylen = cie_append(body, bodylen, cie_dapp_oid, sizeof(cie_dapp_oid));
	bodylen = cie_append(body, bodylen, cie_dapp_module, sizeof(cie_dapp_module));
	bodylen = cie_append(body, bodylen, cie_term_pubexp, sizeof(cie_term_pubexp));
	if (bodylen <= cut)
		return SC_ERROR_INVALID_DATA;

	rv = cie_sha256(card->ctx, body, bodylen, digest);
	if (rv == SC_SUCCESS)
		rv = cie_sign_frame(priv->ext_mod, sizeof(priv->ext_mod), cie_ext_auth_priv_exp,
				sizeof(cie_ext_auth_priv_exp), body, cut, digest, sig, &siglen);
	if (rv == SC_SUCCESS)
		rv = cie_tlv_put(inner, &innerlen, sizeof(inner), 0x5F37, sig, siglen);
	if (rv == SC_SUCCESS)
		rv = cie_tlv_put(inner, &innerlen, sizeof(inner), 0x5F38, body + cut,
				bodylen - cut);
	if (rv == SC_SUCCESS)
		rv = cie_tlv_put(inner, &innerlen, sizeof(inner), 0x42, priv->ext_chr + 4,
				priv->ext_chr_len - 4);
	*certlen = 0;
	if (rv == SC_SUCCESS)
		rv = cie_tlv_put(cert, certlen, cap, 0x7F21, inner, innerlen);
	return rv;
}

/* Section 6.10.3. On success "challenge" holds RND.ICC. */
static int
cie_external_auth(sc_card_t *card, const struct cie_priv *priv, u8 challenge[8])
{
	u8 cert[CIE_BUF_SIZE], dummy[256], prnd[CIE_MAX_RSA_BYTES], hash[32];
	u8 sign[CIE_MAX_RSA_BYTES], resp[CIE_MAX_RSA_BYTES + 16];
	size_t certlen = 0, dummylen = sizeof(dummy), got = 8;
	size_t signlen = sizeof(sign), padlen = sizeof(cie_dapp_module) - 34;
	int rv;

	rv = cie_terminal_cert(card, priv, cert, sizeof(cert), &certlen);
	if (rv != SC_SUCCESS)
		return rv;

	/* From here on every command is protected. The first one carries an
	 * explicit Le of zero, as the middleware does. */
	rv = cie_apdu(card, 0x22, 0x81, 0xB6, cie_mse_ext_auth,
			sizeof(cie_mse_ext_auth), 0, dummy, &dummylen, NULL);
	if (rv == SC_SUCCESS)
		rv = cie_apdu(card, 0x2A, 0x00, 0xAE, cert, certlen, CIE_NO_LE, NULL, NULL, NULL);
	if (rv == SC_SUCCESS)
		rv = cie_apdu(card, 0x22, 0x81, 0xA4, cie_mse_challenge,
				sizeof(cie_mse_challenge), CIE_NO_LE, NULL, NULL, NULL);
	if (rv == SC_SUCCESS)
		rv = cie_apdu(card, 0x84, 0x00, 0x00, NULL, 0, 8, challenge, &got, NULL);
	if (rv != SC_SUCCESS)
		return rv;
	if (got != 8)
		return SC_ERROR_INVALID_DATA;

	if (RAND_bytes(prnd, (int)padlen) != 1)
		return SC_ERROR_SM_RAND_FAILED;
	rv = cie_dapp_hash(card, priv, prnd, padlen, priv->dh_pub, priv->dh_pub_len,
			cie_sn_ifd, challenge, priv->dh_icc_pub, priv->dh_icc_pub_len, hash);
	if (rv == SC_SUCCESS)
		rv = cie_sign_frame(cie_dapp_module, sizeof(cie_dapp_module), cie_dapp_priv_exp,
				sizeof(cie_dapp_priv_exp), prnd, padlen, hash, sign, &signlen);
	if (rv == SC_SUCCESS) {
		memcpy(resp, cie_sn_ifd, sizeof(cie_sn_ifd));
		memcpy(resp + sizeof(cie_sn_ifd), sign, signlen);
		rv = cie_apdu(card, 0x82, 0x00, 0x00, resp, sizeof(cie_sn_ifd) + signlen,
				CIE_NO_LE, NULL, NULL, NULL);
	}
	sc_mem_clear(prnd, sizeof(prnd));
	sc_mem_clear(hash, sizeof(hash));
	return rv;
}

/* Section 6.10.4. "rndifd" is RND.IFD, the challenge the card signs. */
static int
cie_internal_auth(sc_card_t *card, const struct cie_priv *priv, const u8 rndifd[8])
{
	u8 resp[CIE_BUF_SIZE], dec[CIE_MAX_RSA_BYTES], hash[32];
	size_t resplen = sizeof(resp), declen = sizeof(dec);
	size_t padlen = priv->dapp_mod_len - 34;
	int rv;

	rv = cie_apdu(card, 0x22, 0x41, 0xA4, cie_mse_internal_auth,
			sizeof(cie_mse_internal_auth), CIE_NO_LE, NULL, NULL, NULL);
	if (rv == SC_SUCCESS)
		rv = cie_apdu(card, 0x88, 0x00, 0x00, rndifd, 8, CIE_NO_LE, resp, &resplen, NULL);
	if (rv != SC_SUCCESS)
		return rv;
	if (resplen != sizeof(cie_sn_ifd) + priv->dapp_mod_len)
		return SC_ERROR_INVALID_DATA;

	/* The card proves possession of the key read from EF.Int.Kpub. Section
	 * 6.10.4 also asks for that key to be validated through EF.SOD, which is
	 * deliberately not done (see the trust model at the top of the file). */
	rv = cie_mod_exp(priv->dapp_mod, priv->dapp_mod_len, priv->dapp_exp,
			priv->dapp_exp_len, resp + sizeof(cie_sn_ifd),
			resplen - sizeof(cie_sn_ifd), dec, &declen);
	if (rv != SC_SUCCESS)
		return rv;
	if (dec[0] != 0x6A || dec[declen - 1] != 0xBC) {
		/* Section 6.10.4 shows the response as a plain RSA private-key
		 * operation. A signer following ISO 9796-2 may return n - s
		 * instead of s, and for an odd exponent that recovers n - block,
		 * so accept both forms. */
		if (cie_complement(priv->dapp_mod, priv->dapp_mod_len, dec) !=
						SC_SUCCESS ||
				dec[0] != 0x6A || dec[declen - 1] != 0xBC) {
			rv = SC_ERROR_SM_AUTHENTICATION_FAILED;
			goto cleanup;
		}
	}
	/* resp starts with SN.ICC. */
	rv = cie_dapp_hash(card, priv, dec + 1, padlen, priv->dh_icc_pub, priv->dh_icc_pub_len,
			resp, rndifd, priv->dh_pub, priv->dh_pub_len, hash);
	if (rv != SC_SUCCESS)
		goto cleanup;
	if (CRYPTO_memcmp(hash, dec + 1 + padlen, sizeof(hash)) != 0) {
		sc_log(card->ctx, "CIE: internal authentication failed");
		rv = SC_ERROR_SM_AUTHENTICATION_FAILED;
	}
cleanup:
	sc_mem_clear(dec, sizeof(dec));
	sc_mem_clear(hash, sizeof(hash));
	return rv;
}

/*
 * IAS::DAPP restarts the SSC from the low four bytes of each challenge, card
 * first and terminal second.
 */
static int
cie_restart_ssc(sc_card_t *card, const u8 challenge[8], const u8 rndifd[8])
{
	struct cie_sm *sm = cie_sm_data(card);

	if (!sm)
		return SC_ERROR_SM_NOT_INITIALIZED;
	memcpy(sm->ssc, challenge + 4, 4);
	memcpy(sm->ssc + 4, rndifd + 4, 4);
	return SC_SUCCESS;
}

static int
cie_dapp(sc_card_t *card, struct cie_priv *priv)
{
	u8 challenge[8], rndifd[8];
	int rv;

	if (priv->dapp_mod_len < 64 || priv->dapp_exp_len == 0)
		return SC_ERROR_INVALID_DATA;
	rv = cie_external_auth(card, priv, challenge);
	if (rv != SC_SUCCESS)
		return rv;
	if (RAND_bytes(rndifd, sizeof(rndifd)) != 1)
		return SC_ERROR_SM_RAND_FAILED;
	rv = cie_internal_auth(card, priv, rndifd);
	if (rv != SC_SUCCESS)
		return rv;
	return cie_restart_ssc(card, challenge, rndifd);
}

static int
cie_handshake(sc_card_t *card)
{
	struct cie_priv *priv = DRVDATA(card);
	u8 pan[128];
	size_t panlen = 0;
	int rv;

	cie_session_stop(card);
	rv = cie_select_mgmt(card, priv->family);
	if (rv == SC_SUCCESS)
		rv = cie_read_ef(card, CIE_FID_PAN, pan, sizeof(pan), &panlen);
	if (rv != SC_SUCCESS) {
		rv = cie_select(card, 0x00, 0x00, NULL, 0);
		if (rv == SC_SUCCESS)
			rv = cie_read_ef(card, CIE_FID_PAN, pan, sizeof(pan), &panlen);
	}
	if (rv != SC_SUCCESS)
		return rv;
	card->serialnr.len = 0;
	if (panlen >= 11) {
		memcpy(card->serialnr.value, pan + 5, 6);
		card->serialnr.len = 6;
	} else {
		card->serialnr.len = MIN(panlen, (size_t)SC_MAX_SERIALNR);
		memcpy(card->serialnr.value, pan, card->serialnr.len);
	}

	rv = cie_select(card, 0x04, 0x0C, cie_aid, sizeof(cie_aid));
	if (rv == SC_SUCCESS)
		rv = cie_read_dapp_pubkey(card, priv);
	if (rv == SC_SUCCESS)
		rv = cie_init_dh_param(card, priv);
	if (rv == SC_SUCCESS)
		rv = cie_init_ext_auth(card, priv);
	if (rv == SC_SUCCESS)
		rv = cie_dh_exchange(card, priv);
	if (rv == SC_SUCCESS)
		rv = cie_dapp(card, priv);
	if (rv != SC_SUCCESS)
		cie_session_stop(card);
	return rv;
}

/*
 * Restore a lost channel before a protected command. If the reader already
 * reported a reset, resetting again would disrupt other clients.
 */
static int
cie_ensure_sm(sc_card_t *card)
{
	struct cie_priv *priv = DRVDATA(card);
	int rv;

	if (cie_sm_active(card))
		return SC_SUCCESS;
	if (!priv->reader_reset) {
		rv = sc_reset(card, 0);
		if (rv != SC_SUCCESS)
			return rv;
	}
	return cie_handshake(card);
}

static int
cie_reader_lock_obtained(sc_card_t *card, int was_reset)
{
	if (was_reset && DRVDATA(card)) {
		cie_session_stop(card);
		DRVDATA(card)->reader_reset = 1;
	}
	return SC_SUCCESS;
}

/* --- Card detection ------------------------------------------------- */

/* Family patterns follow cie-pkcs11/CSP/ATR.cpp; cie_match_card() confirms
 * the ATR with the ID.Servizi file before the driver is used. */
static const u8 cie_atr_nxp[] = {0x80, 0x31, 0x80, 0x65, 0x49, 0x54, 0x4E, 0x58, 0x50};
/* Include the contactless ATR interface bytes. Contact cards such as the
 * Uruguayan ID share the Gemalto historical bytes. */
static const u8 cie_atr_gemalto[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0xB0, 0x85,
		0x04, 0x00, 0x11};
static const u8 cie_atr_gemalto2[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0xB0, 0x85,
		0x03, 0x00, 0xEF};
static const u8 cie_atr_stm3[] = {0x80, 0x01, 0x80, 0x66, 0x47, 0x50, 0x00, 0xB8,
		0x00, 0x94, 0x82, 0x90, 0x00, 0xC5};
static const u8 cie_atr_stm[] = {0x80, 0x66, 0x47, 0x50, 0x00, 0xB8, 0x00, 0x7F};
static const u8 cie_atr_stm2[] = {0x3B, 0x80, 0x80, 0x01, 0x01};
static const u8 cie_atr_actalis[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0x49, 0x54,
		0x4A, 0x34, 0x41, 0x12, 0x0F, 0xFF, 0x82, 0x90, 0x00, 0x88};
static const u8 cie_atr_actalis_2023[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0x49, 0x54,
		0x4A, 0x34, 0x43, 0x12, 0x0F, 0xFF, 0x82, 0x90, 0x00, 0x8A};
static const u8 cie_atr_actalis_b946[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0x49, 0x54,
		0x4A, 0x34, 0x4C, 0x12, 0x0F, 0xFF, 0x82, 0x90, 0x00, 0x85};
static const u8 cie_atr_bit4id[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0x49, 0x54,
		0x4A, 0x34, 0x42, 0x12, 0x0F, 0xFF, 0x82, 0x90, 0x00, 0x8B};
static const u8 cie_atr_bit4id_2023[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0x49, 0x54,
		0x4A, 0x34, 0x44, 0x12, 0x0F, 0xFF, 0x82, 0x90, 0x00, 0x8D};
static const u8 cie_atr_bit4id_b9547[] = {0x80, 0x01, 0x80, 0x31, 0x80, 0x65, 0x49, 0x54,
		0x4A, 0x34, 0x49, 0x12, 0x0F, 0xFF, 0x82, 0x90, 0x00, 0x80};
/* ITJ4 fallback follows get_family_type() in OpenCIE-PKCS11,
 * shared/src/csp/atr.cpp (Gianluca Boiano, LGPL-3.0-or-later). */
static const u8 cie_atr_itj4[] = {0x80, 0x31, 0x80, 0x65, 0x49, 0x54, 0x4A, 0x34};

static const struct {
	const u8 *pattern;
	size_t len;
	int exact; /* the whole ATR, not just a part of it */
	int family;
} cie_atrs[] = {
#define CIE_ATR(p, fam, exact) {p, sizeof(p), exact, fam}
		CIE_ATR(cie_atr_nxp, CIE_FAMILY_NXP, 0),
		CIE_ATR(cie_atr_gemalto, CIE_FAMILY_GEMALTO, 0),
		CIE_ATR(cie_atr_gemalto2, CIE_FAMILY_GEMALTO, 0),
		CIE_ATR(cie_atr_stm3, CIE_FAMILY_STM, 0),
		CIE_ATR(cie_atr_stm, CIE_FAMILY_STM, 0),
		CIE_ATR(cie_atr_stm2, CIE_FAMILY_STM, 1),
		CIE_ATR(cie_atr_actalis, CIE_FAMILY_ACTALIS, 0),
		CIE_ATR(cie_atr_actalis_2023, CIE_FAMILY_ACTALIS, 0),
		CIE_ATR(cie_atr_actalis_b946, CIE_FAMILY_ACTALIS, 0),
		CIE_ATR(cie_atr_bit4id, CIE_FAMILY_BIT4ID, 0),
		CIE_ATR(cie_atr_bit4id_2023, CIE_FAMILY_BIT4ID, 0),
		CIE_ATR(cie_atr_bit4id_b9547, CIE_FAMILY_BIT4ID, 0),
		CIE_ATR(cie_atr_itj4, CIE_FAMILY_ACTALIS, 0),
#undef CIE_ATR
};

static int
cie_family_from_atr(const sc_card_t *card)
{
	size_t i, j;

	for (i = 0; i < sizeof(cie_atrs) / sizeof(cie_atrs[0]); i++) {
		size_t plen = cie_atrs[i].len;

		if (card->atr.len < plen || (cie_atrs[i].exact && card->atr.len != plen))
			continue;
		for (j = 0; j + plen <= card->atr.len; j++)
			if (memcmp(card->atr.value + j, cie_atrs[i].pattern, plen) == 0)
				return cie_atrs[i].family;
	}
	return CIE_FAMILY_UNKNOWN;
}

static int
cie_match_card(sc_card_t *card)
{
	int family = cie_family_from_atr(card);
	u8 buf[CIE_MAX_READ];
	size_t len = 0;

	if (family == CIE_FAMILY_UNKNOWN)
		return 0;
	/* EF.ID_Servizi is readable without a secure channel (section 6.9,
	 * Annex A), so it confirms the application before any handshake. */
	return cie_select_mgmt(card, family) == SC_SUCCESS &&
	       cie_select(card, 0x04, 0x0C, cie_aid, sizeof(cie_aid)) == SC_SUCCESS &&
	       cie_read_ef(card, CIE_FID_ID_SERVIZI, buf, sizeof(buf), &len) == SC_SUCCESS;
}

/* --- Card operations ------------------------------------------------ */

static int
cie_finish(sc_card_t *card)
{
	struct cie_priv *priv = DRVDATA(card);

	cie_session_stop(card);
	if (priv != NULL) {
		sc_mem_clear(priv, sizeof(*priv));
		free(priv);
		card->drv_data = NULL;
	}
	return SC_SUCCESS;
}

static int
cie_init(sc_card_t *card)
{
	struct cie_priv *priv = calloc(1, sizeof(*priv));
	unsigned long flags;
	int rv;

	if (priv == NULL)
		return SC_ERROR_OUT_OF_MEMORY;
	card->drv_data = priv;
	priv->family = cie_family_from_atr(card);
	if (priv->family == CIE_FAMILY_UNKNOWN) {
		cie_finish(card);
		return SC_ERROR_INVALID_CARD;
	}

	card->type = SC_CARD_TYPE_CIE_3_0;
	card->max_recv_size = 256;
	card->max_send_size = CIE_PLAIN_SEND;

	/* The card applies PKCS#1 v1.5 type 1 padding itself. */
	flags = SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01 |
		SC_ALGORITHM_RSA_HASH_NONE | SC_ALGORITHM_RSA_HASH_SHA1 |
		SC_ALGORITHM_RSA_HASH_SHA224 | SC_ALGORITHM_RSA_HASH_SHA256 |
		SC_ALGORITHM_RSA_HASH_SHA384 | SC_ALGORITHM_RSA_HASH_SHA512;
	rv = _sc_card_add_rsa_alg(card, 2048, flags, 0);
	if (rv == SC_SUCCESS) {
		/* The emulation covers the whole card. */
		sc_free_apps(card);
		card->app_count = 0;
		rv = cie_handshake(card);
	}
	if (rv != SC_SUCCESS)
		cie_finish(card);
	return rv;
}

static int
cie_select_file(sc_card_t *card, const struct sc_path *path,
		struct sc_file **file_out)
{
	unsigned int fid;
	int rv;

	if (file_out != NULL)
		*file_out = NULL;
	if (path->len < 2 || path->type == SC_PATH_TYPE_DF_NAME)
		return SC_ERROR_INVALID_ARGUMENTS;
	fid = ((unsigned int)path->value[path->len - 2] << 8) | path->value[path->len - 1];

	if (fid != 0x3F00) {
		rv = cie_ensure_sm(card);
		if (rv == SC_SUCCESS)
			rv = cie_select_fid(card, fid);
		if (rv != SC_SUCCESS)
			return rv;
	}
	/* The PKCS#15 MF is virtual and does not trigger a SELECT (the
	 * physical MF is selected by the handshake). EF sizes are not read
	 * from the card; 4096 is a conventional upper bound for the EFs. */
	if (file_out != NULL) {
		struct sc_file *file = sc_file_new();

		if (file == NULL)
			return SC_ERROR_OUT_OF_MEMORY;
		file->path = *path;
		file->type = fid == 0x3F00 ? SC_FILE_TYPE_DF : SC_FILE_TYPE_WORKING_EF;
		file->ef_structure = SC_FILE_EF_TRANSPARENT;
		file->size = fid == 0x3F00 ? 0 : 4096;
		*file_out = file;
	}
	return SC_SUCCESS;
}

static int
cie_read_binary(sc_card_t *card, unsigned int idx, u8 *buf,
		size_t count, unsigned long *flags)
{
	/* EF.Seriale and EF.Cert_CIE are readable only through the secure channel
	 * after the PIN check (Annex A, "SM and PIN"). A new handshake cannot
	 * restore the selected EF or the PIN, so a lost channel is an error. */
	if (!cie_sm_active(card))
		return SC_ERROR_SM_NOT_INITIALIZED;
	return sc_get_iso7816_driver()->ops->read_binary(card, idx, buf,
			MIN(count, (size_t)CIE_MAX_READ), flags);
}

static int
cie_set_security_env(sc_card_t *card,
		const sc_security_env_t *env, int se_num)
{
	struct cie_priv *priv = DRVDATA(card);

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
cie_compute_signature(sc_card_t *card, const u8 *data,
		size_t datalen, u8 *out, size_t outlen)
{
	struct cie_priv *priv = DRVDATA(card);
	u8 encoded[512];
	size_t got = outlen;
	unsigned long flags, hash;
	int rv;

	/* A reset invalidates both the security environment and the login.
	 * Report the lost login first so PKCS#11 can clear its slot state. */
	if (!cie_sm_active(card))
		return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
	if (!priv->sec_env_valid)
		return SC_ERROR_SM_NOT_INITIALIZED;
	if (!out || !data || outlen < 256)
		return SC_ERROR_BUFFER_TOO_SMALL;
	if (priv->sec_env.algorithm != SC_ALGORITHM_RSA ||
			priv->sec_env.key_size_bits != 2048)
		return SC_ERROR_NOT_SUPPORTED;

	flags = priv->sec_env.algorithm_flags;
	if ((flags & SC_ALGORITHM_RSA_PADS) != SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01)
		return SC_ERROR_NOT_SUPPORTED;
	/* The key of the authentication certificate does not allow COMPUTE
	 * DIGITAL SIGNATURE; only INTERNAL AUTHENTICATE after the PIN check
	 * (Annex A, SDO Cert_CIE.Kpriv). As in IAS::Sign, that command applies the
	 * type 1 padding. With HASH_NONE the caller already supplied the data. */
	hash = flags & SC_ALGORITHM_RSA_HASHES & ~SC_ALGORITHM_RSA_HASH_NONE;
	if (hash != 0) {
		size_t elen = sizeof(encoded);

		rv = sc_pkcs1_encode(card->ctx, hash | SC_ALGORITHM_RSA_PAD_NONE,
				data, datalen, encoded, &elen, 2048, NULL);
		if (rv != SC_SUCCESS)
			return rv;
		data = encoded;
		datalen = elen;
	}
	if (datalen == 0 || datalen > 245)
		return SC_ERROR_INVALID_ARGUMENTS;

	rv = cie_apdu(card, 0x22, 0x41, 0xA4, cie_mse_sign, sizeof(cie_mse_sign),
			CIE_NO_LE, NULL, NULL, NULL);
	if (rv == SC_SUCCESS)
		rv = cie_apdu(card, 0x88, 0x00, 0x00, data, datalen, CIE_NO_LE, out, &got, NULL);
	if (rv != SC_SUCCESS)
		return rv;
	return got == 256 ? (int)got : SC_ERROR_INVALID_DATA;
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

/* Annex A permits reading the PIN and PUK control parameters after DAPP.
 * Read the DOCP of the requested SDO only. Never probe with an empty VERIFY. */
static void
cie_pin_counters(struct sc_pin_cmd_pin *pin, u8 id, const u8 *resp, size_t len)
{
	const u8 *sdo, *docp, *value;
	size_t sdolen, docplen, n;

	if (!cie_tlv_find(resp, len, 0xBF8100 | id, 0, &sdo, &sdolen) ||
			!cie_tlv_find(sdo, sdolen, IASECC_DOCP_TAG, 0, &docp, &docplen))
		return;
	if (cie_tlv_find(docp, docplen, IASECC_DOCP_TAG_TRIES_MAXIMUM, 0, &value, &n)) {
		if (n != 1 || !*value)
			return;
		pin->max_tries = *value;
	}
	if (cie_tlv_find(docp, docplen, IASECC_DOCP_TAG_TRIES_REMAINING, 0, &value, &n) &&
			n == 1 && *value <= pin->max_tries)
		pin->tries_left = *value;
}

static void
cie_pin_get_info(sc_card_t *card, u8 ref, struct sc_pin_cmd_data *data)
{
	u8 id = ref & 0x7F;
	u8 req[] = {0x4D, 0x08, 0x70, 0x06, 0xBF, 0x81, id, 0x02, IASECC_DOCP_TAG, 0x80};
	u8 resp[256];
	size_t len = 0;
	int active = cie_sm_active(card);

	/* Keep the Annex A limits and unknown retry count if GET DATA is unavailable. */
	data->pin1.max_tries = ref == CIE_PUK_REF ? 10 : 3;
	data->pin1.logged_in = ref == CIE_PIN_REF && !active
					       ? SC_PIN_STATE_LOGGED_OUT
					       : SC_PIN_STATE_UNKNOWN;
	if (active && cie_get_data(card, req, sizeof(req), resp, sizeof(resp), &len) == SC_SUCCESS)
		cie_pin_counters(&data->pin1, id, resp, len);
}

/*
 * Annex A: verifying the PUK needs the secure channel and the completed DAPP,
 * and RESET RETRY COUNTER on the PIN needs the PUK to have been verified. So
 * verify the PUK, clear the counter, then set the new PIN.
 */
static int
cie_pin_unblock(sc_card_t *card, u8 ref, struct sc_pin_cmd_data *data)
{
	unsigned int sw = 0;
	int rv;

	rv = cie_apdu(card, 0x20, 0x00, CIE_PUK_REF, data->pin1.data,
			data->pin1.len, CIE_NO_LE, NULL, NULL, &sw);
	if (rv == SC_SUCCESS)
		rv = cie_apdu(card, 0x2C, 0x03, ref, NULL, 0, CIE_NO_LE, NULL, NULL, &sw);
	if (rv == SC_SUCCESS)
		rv = cie_apdu(card, 0x2C, 0x02, ref, data->pin2.data,
				data->pin2.len, CIE_NO_LE, NULL, NULL, &sw);
	if ((sw & 0xFFF0) == 0x63C0)
		data->pin1.tries_left = sw & 0x0F;
	return rv;
}

static int
cie_pin_cmd(sc_card_t *card, struct sc_pin_cmd_data *data)
{
	u8 ref = (u8)data->pin_reference;
	int rv;

	/* No PIN pad: the PIN always arrives from the host over SM. */
	if (data->flags & SC_PIN_CMD_USE_PINPAD)
		return SC_ERROR_NOT_SUPPORTED;
	if (ref != CIE_PIN_REF && (data->cmd != SC_PIN_CMD_GET_INFO || ref != CIE_PUK_REF))
		return SC_ERROR_NOT_SUPPORTED;
	data->pin1.tries_left = -1;

	if (data->cmd == SC_PIN_CMD_GET_INFO) {
		cie_pin_get_info(card, ref, data);
		return SC_SUCCESS;
	}
	if (!cie_valid_pin(data->pin1.data, data->pin1.len))
		return SC_ERROR_INVALID_PIN_LENGTH;
	if (data->cmd != SC_PIN_CMD_VERIFY && !cie_valid_pin(data->pin2.data, data->pin2.len))
		return SC_ERROR_INVALID_PIN_LENGTH;
	rv = cie_ensure_sm(card);
	if (rv != SC_SUCCESS)
		return rv;

	switch (data->cmd) {
	case SC_PIN_CMD_VERIFY:
	case SC_PIN_CMD_CHANGE:
		return sc_get_iso7816_driver()->ops->pin_cmd(card, data);
	case SC_PIN_CMD_UNBLOCK:
		return cie_pin_unblock(card, ref, data);
	default:
		return SC_ERROR_NOT_SUPPORTED;
	}
}

static int
cie_logout(sc_card_t *card)
{
	int rv;

	cie_session_stop(card);
	rv = sc_reset(card, 0);
	if (rv != SC_SUCCESS)
		return rv;
	return cie_handshake(card);
}

struct sc_card_driver *
sc_get_cie_driver(void)
{
	struct sc_card_driver *iso_drv = sc_get_iso7816_driver();

	/* Reuse ISO status-word and FCI handling. Other operations need
	 * CIE-specific session management and APDU parameters. */
	cie_ops.check_sw = iso_drv->ops->check_sw;
	cie_ops.process_fci = iso_drv->ops->process_fci;
	cie_ops.construct_fci = iso_drv->ops->construct_fci;
	cie_ops.get_response = cie_get_response;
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

#endif /* ENABLE_OPENSSL && ENABLE_SM */
