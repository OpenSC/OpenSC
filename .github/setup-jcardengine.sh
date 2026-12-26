#!/bin/bash

set -ex -o xtrace

JCARDENGINE_VERSION="v26.08.23"
JCARDENGINE_SHA256="9a30b56748d635a86c77cfdf3df1ebb634e97c8135d84efaf23ffb183b87b674"

# JCardEngine needs Java 17 or newer
export JAVA_HOME="/usr/lib/jvm/java-17-openjdk-$(dpkg --print-architecture)"
export PATH="$JAVA_HOME/bin:$PATH"
java -version

# VSmartcard
./.github/setup-vsmartcard.sh

# JCardEngine
if [ ! -f "jcard.jar" ]; then
	curl -fsSL --retry 3 -o jcard.jar "https://github.com/martinpaljak/JCardEngine/releases/download/$JCARDENGINE_VERSION/jcard.jar"
fi
echo "$JCARDENGINE_SHA256  jcard.jar" | sha256sum -c -
