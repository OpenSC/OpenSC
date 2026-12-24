/*
 * cie.h: Shared constants for the Italian CIE 3.0 (IAS/ECC) card driver.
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

#ifndef _OPENSC_CIE_H
#define _OPENSC_CIE_H

#include "libopensc/types.h"

/* CIE 3.0 application identifier (DF_CIE). */
#define CIE_AID	    {0xA0, 0x00, 0x00, 0x00, 0x00, 0x39}

/* IAS/ECC applet identifier used by Gemalto and STM cards. */
#define CIE_IAS_AID	{0xA0, 0x00, 0x00, 0x00, 0x30, 0x80, 0x00, 0x00, 0x00, 0x09, 0x81, 0x60, 0x01}

/* CIE 3.0, sections 6.8 and 6.9 and Annex A. */
#define CIE_FID_ID_SERVIZI   0x1001
#define CIE_FID_INT_KPUB     0x1004
#define CIE_FID_PAN	     0xD003 /* EF.SN.ICC, under MF */

/*
 * PIN, PUK and key references. Annex A (SE KEY, SE PIN, SE PUK, SE DAPP)
 * gives local PIN 1 and 2 as 0x81 and 0x82, and local PrK 1 and 2 as 0x81
 * (authentication certificate key) and 0x82 (internal authentication key).
 * DH and ExtCV references follow IAS::DHKeyExchange and IAS::DAPP.
 */
#define CIE_PIN_REF	     0x81
#define CIE_PUK_REF	     0x82
#define CIE_SIGN_KEY_REF     0x81
#define CIE_DH_KEY_REF	     0x81
#define CIE_EXT_AUTH_KEY_REF 0x84
#define CIE_INT_AUTH_KEY_REF 0x82

/* PKCS#15 object identifiers. */
#define CIE_AUTH_ID 0x01
#define CIE_PUK_ID  0x02
#define CIE_CERT_ID 0x01

/* Local byte capacity for variable-length DH and DAPP operands.
 * The authentication certificate key is RSA-2048. */
#define CIE_MAX_RSA_BYTES 512

enum cie_family {
	CIE_FAMILY_GEMALTO = 1,
	CIE_FAMILY_STM,
	CIE_FAMILY_NXP,
	CIE_FAMILY_ACTALIS,
	CIE_FAMILY_BIT4ID,
	CIE_FAMILY_UNKNOWN
};

#endif /* _OPENSC_CIE_H */
