#!/bin/bash
SOURCE_PATH=${SOURCE_PATH:-..}

TOKENTYPE=$1
TOKENTYPE=${TOKENTYPE:-$TEST_PKCS11_BACKEND}

if [ "${TOKENTYPE}" == "" ]; then
	TOKENTYPE=softhsm
	echo "No tokentype provided, running with SoftHSM"
fi

source $SOURCE_PATH/tests/common.sh $TOKENTYPE

echo "======================================================="
echo "Setup $TOKENTYPE"
echo "======================================================="
if [[ ! -f $P11LIB ]]; then
	echo "WARNING: The $TOKENTYPE is not installed. Can not run this test"
	exit 77;
fi

initialize_token

# UTF-8, characters that are not allowed in a URI, a control character
LABELS=("Müller key" 'Key<1> a|b {x}' 'a\b^c`d' $'tab\there')
ENCODED=("M%C3%BCller%20key" "Key%3C1%3E%20a%7Cb%20%7Bx%7D" 'a%5Cb%5Ec%60d' "tab%09here")
# --read-attribute prints a label with a control character as hex
SHOWN=("Müller key" 'Key<1> a|b {x}' 'a\b^c`d' "7461620968657265")

for i in "${!LABELS[@]}"; do
	ID=3$i
	echo "======================================================="
	echo "URI of the object labeled \"${LABELS[$i]}\""
	echo "======================================================="
	$PKCS11_TOOL "${PRIV_ARGS[@]}" --keygen --key-type AES:16 --label "${LABELS[$i]}" --id $ID > /dev/null
	assert $? "Failed to generate the AES key"
	URI=$($PKCS11_TOOL "${PRIV_ARGS[@]}" --type secrkey --id $ID -O | sed -n 's/^ *uri: *//p')
	echo "$URI"
	[[ "$URI" == *";object=${ENCODED[$i]};"* ]]
	assert $? "The label is not percent-encoded in the URI"
	$PKCS11_TOOL --uri "$URI?module-path=${P11LIB}&pin-value=${PINVALUE:-$PIN}" \
		--read-attribute CKA_LABEL > attrs.out
	assert $? "The URI printed by --list-objects is not accepted by --uri"
	grep -qxF "CKA_LABEL: ${SHOWN[$i]}" attrs.out
	assert $? "The URI selected an object with another label"
done

echo "======================================================="
echo "Cleanup"
echo "======================================================="
token_cleanup

rm -f attrs.out

exit $ERRORS
