/*
 * Copyright (C) 2011-2015 Frank Morgner
 * Copyright (C) 2025-2026 Douglas E. Engert <deengert@gmail.com>
 *
 * This file is part of OpenSC.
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
/**
 * @file
 * @defgroup NIST 800-73-4 Secure Messaging
 * @{
 */
#ifndef _SC_SM_NIST_H
#define _SC_SM_NIST_H

#ifdef __cplusplus
extern "C" {
#endif

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#if ENABLE_ZLIB
#include "libopensc/compression.h"
#endif
#include "libopensc/internal.h"
#include "libopensc/opensc.h"
#include "libopensc/pkcs15.h"
#include "sm/sm-iso.h"

#define NIST_SM_PAIRING_CODE_LEN 8

/* sm_flags */
// clang-format off

#define NIST_SM_FLAGS_SM_CERT_SIGNER_VERIFIED	0x00000001lu
#define NIST_SM_FLAGS_SM_CVC_VERIFIED		0x00000002lu
#define NIST_SM_FLAGS_SM_IN_CVC_VERIFIED	0x00000004lu
#define NIST_SM_FLAGS_SM_CERT_SIGNER_PRESENT	0x00000010lu
#define NIST_SM_FLAGS_SM_CVC_PRESENT		0x00000020lu
#define NIST_SM_FLAGS_SM_IN_CVC_PRESENT		0x00000040lu
#define NIST_SM_FLAGS_SM_IS_ACTIVE		0x00000080lu /* SM has been started */
#define NIST_SM_FLAGS_NEVER			0x00000100lu /* Don't use SM even if card support it */
/* Default is use if card supports it */
/* will use VCI if card supports it for contactless */
#define NIST_SM_FLAGS_ALWAYS			0x00000200lu /* Use SM or quit, VCI requires SM */
#define NIST_SM_VCI_IMPL			0x00000400lu /* VCI implemented */
#define NIST_SM_VCI_WITHOUT_PC			0x00000800lu /* VCI without pairing code OK */
#define NIST_SM_VCI_ACTIVE			0x00002000lu /* VCI is active */
#define NIST_SM_FLAGS_FORCE_IN_CLEAR		0x00004000lu /* force this apdu in the clear */
#define NIST_SM_FLAGS_SM_CERT_SIGNER_COMPRESSED 0x00008000lu /* compressed */
#define NIST_SM_CONTACTLESS			0x00010000lu /* contacless */
#define NIST_SM_FLAGS_FORCE_SM_ON		0x00020000lu /* override sm_nist_pre and use SM */
#define NIST_SM_FLAGS_FORCE_SM_OFF		0x00040000lu /* override sm-nist_pre and not use SM */
#define NIST_SM_FLAGS_PAIRING_PRESENT		0x00080000lu /* Pairing code present and parsed */
#define NIST_SM_FLAGS_PAIRING_FAILED		0x00100000lu /* Pairing code provided */
#define NIST_SM_FLAGS_PAIRING_REQUIRED		0x00200000lu /* Pairing code required for contactless but not present */
#define NIST_SM_FLAGS_IN_SM_NIST_OPEN		0x00400000lu /* Avoid recursive call to sm_nist_open */

// clang-format on

/* 800-73-4  4.1.5 Card Verifiable Certificates */
typedef struct nist_cvc {
	sc_pkcs15_der_t der;	       // Previous read der
	int cpi;		       // Certificate profile indicator (0x80)
	char issuerID[8];	       // Issuer Identification Number
	size_t issuerIDlen;	       //  8 bytes of sha-1 or 16 byte for GUID
	u8 subjectID[16];	       //  Subject Identifier (8) or GUID (16)  == CHUI
	size_t subjectIDlen;	       //  8 bytes of sha-1 or 16 byte for GUID
	struct sc_object_id pubKeyOID; // Public key algorithm object identifier
	u8 *publicPoint;	       // Public point for ECC
	size_t publicPointlen;
	int roleID; // Role Identifier 0x00 or 0x12
	u8 *body;   // signed part of CVC in DER
	size_t bodylen;
	struct sc_object_id signatureAlgOID; // Signature Algroithm Identifier
	u8 *signature;			     // Certificate signature DER
	size_t signaturelen;
} nist_cvc_t;

/*
 * Parameters shared between card driver and sm_nist
 * Owned by card driver and cleared by sc_nist_parms_cleanup
 */

typedef struct sm_nist_params {
	unsigned long flags; /* NIST_SM_* */
	u8 *signer_cert_der; /* maybe compressed */
	size_t signer_cert_der_len;
	char *signer_cert_trusted;
	u8 *sm_in_cvc_der;
	size_t sm_in_cvc_der_len;
	u8 pairing_code[NIST_SM_PAIRING_CODE_LEN];
	u8 csID; /* 0x27 or 0x2E */

	/** @brief Call back function for fine control of what is in the clear */
	/* return 0 to use SM, or SC_ERROR_SM_NOT_APPLIED to send in the clear */
	int (*sm_nist_pre_transmit_callback)(sc_card_t *card, sc_apdu_t *apdu);
} sm_nist_params_t;

int
sm_nist_load_options(sc_card_t *card, sm_nist_params_t *params, char *prefix);

int
sm_nist_verify_cert_chain(sc_card_t *card, sm_nist_params_t *sm_params, X509 *signer_cert);

int
sm_nist_start(sc_card_t *card, sm_nist_params_t *params);

int
sm_nist_open(sc_card_t *card);

int
sm_nist_params_cleanup(sm_nist_params_t *params);

int
sm_nist_decode_cvc(sc_context_t *ctx, u8 **buf, size_t *buflen,
		nist_cvc_t *cvc);

void
sm_nist_clear_cvc_content(nist_cvc_t *cvc);

/* TODO will add when needed */
// int
// sm_nist_encode_cvc(sc_card_t *card, nist_cvc_t *cvc,
//	**buf, size_t *buflen);

#ifdef __cplusplus
}
#endif
#endif
/* @} */
