/*
 * iasecc-cie.h: Support for Italian Electronic Identity Card (CIE 3.0)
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

#ifndef _IASECC_CIE_H
#define _IASECC_CIE_H

#include "opensc.h"

#define CIE_PIN_REF          0x81
#define CIE_PUK_REF          0x82
#define CIE_SIGN_KEY_REF     0x81

#define CIE_AUTH_ID          0x01
#define CIE_PUK_ID           0x02
#define CIE_CERT_ID          0x01

int iasecc_cie_match_card(sc_card_t *card);
int iasecc_cie_init(sc_card_t *card);
void iasecc_cie_bind_ops(sc_card_t *card);

#endif /* _IASECC_CIE_H */
