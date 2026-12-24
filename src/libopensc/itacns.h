#ifndef _OPENSC_ITACNS_H
#define _OPENSC_ITACNS_H

typedef struct {
	u8 ic_manufacturer_code;
	u8 mask_manufacturer_code;
	sc_security_env_t sec_env;
} itacns_drv_data_t;

#define ITACNS_ICMAN_INFINEON		0x05

#define ITACNS_MASKMAN_IDEMIA		0x05
#define ITACNS_MASKMAN_SIEMENS		0x08
#define ITACNS_MASKMAN_STINCARD		0x09

#define ITACNS_EC_FIELD_LENGTH		256

#endif /* _OPENSC_ITACNS_H */
