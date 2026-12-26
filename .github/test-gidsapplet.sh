#!/bin/bash

set -ex -o xtrace

source .github/setup-valgrind.sh

# install the opensc
sudo make install
export LD_LIBRARY_PATH=/usr/local/lib

# setup java stuff
. .github/setup-jcardengine.sh

# GidsApplet
if [ ! -d "GidsApplet" ]; then
	git clone https://github.com/vletoux/GidsApplet.git;
fi
javac -classpath jcard.jar -d GidsApplet/classes GidsApplet/src/import4096/com/mysmartlogon/gidsApplet/Config.java GidsApplet/src/main/com/mysmartlogon/gidsApplet/*.java;

# prepare pcscd
. .github/restart-pcscd.sh
sleep 5

# start the applet and run couple of commands against that
java -jar jcard.jar --vsmartcard --vsmartcard-atr 3B80800101 --applet com.mysmartlogon.gidsApplet.GidsApplet --aid A000000397425446590201 GidsApplet/classes >/dev/null &
PID=$!;
sleep 5;

$VALGRIND opensc-tool -n;
$VALGRIND gids-tool --initialize --pin 123456 --admin-key 000000000000000000000000000000000000000000000000 --serial 00000000000000000000000000000000;
kill -9 $PID
