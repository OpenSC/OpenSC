#!/bin/bash

set -ex -o xtrace

source .github/setup-valgrind.sh

# install the opensc
sudo make install
export LD_LIBRARY_PATH=/usr/local/lib

# the applet runs in jCardSim, or in JCardEngine with "jcardengine" as argument
SIMULATOR="${1:-jcardsim}"

# setup java stuff
if [ "$SIMULATOR" == "jcardengine" ]; then
	. .github/setup-jcardengine.sh
else
	. .github/setup-java.sh
fi

# GidsApplet
if [ ! -d "GidsApplet" ]; then
	git clone https://github.com/vletoux/GidsApplet.git;
fi
if [ "$SIMULATOR" == "jcardengine" ]; then
	javac -classpath jcard.jar -d GidsApplet/classes GidsApplet/src/import4096/com/mysmartlogon/gidsApplet/Config.java GidsApplet/src/main/com/mysmartlogon/gidsApplet/*.java;
else
	javac -classpath jcardsim/target/jcardsim-3.0.5-SNAPSHOT.jar GidsApplet/src/import4096/com/mysmartlogon/gidsApplet/Config.java GidsApplet/src/main/com/mysmartlogon/gidsApplet/*.java;
	echo "com.licel.jcardsim.card.applet.0.AID=A000000397425446590201" > gids_jcardsim.cfg;
	echo "com.licel.jcardsim.card.applet.0.Class=com.mysmartlogon.gidsApplet.GidsApplet" >> gids_jcardsim.cfg;
	echo "com.licel.jcardsim.card.ATR=3B80800101" >> gids_jcardsim.cfg;
	echo "com.licel.jcardsim.vsmartcard.host=localhost" >> gids_jcardsim.cfg;
	echo "com.licel.jcardsim.vsmartcard.port=35963" >> gids_jcardsim.cfg;
fi

# prepare pcscd
. .github/restart-pcscd.sh
sleep 5

# start the applet and run couple of commands against that
if [ "$SIMULATOR" == "jcardengine" ]; then
	java -jar jcard.jar --vsmartcard --vsmartcard-atr 3B80800101 --applet com.mysmartlogon.gidsApplet.GidsApplet --aid A000000397425446590201 GidsApplet/classes >/dev/null &
else
	java -noverify -cp GidsApplet/src/main/:jcardsim/target/jcardsim-3.0.5-SNAPSHOT.jar com.licel.jcardsim.remote.VSmartCard gids_jcardsim.cfg >/dev/null &
fi
PID=$!;
sleep 5;

if [ "$SIMULATOR" == "jcardsim" ]; then
	# create the applet, JCardEngine installs it on its own
	$VALGRIND opensc-tool --card-driver default --send-apdu 80b80000190bA0000003974254465902010bA00000039742544659020100;
fi
$VALGRIND opensc-tool -n;
$VALGRIND gids-tool --initialize --pin 123456 --admin-key 000000000000000000000000000000000000000000000000 --serial 00000000000000000000000000000000;
kill -9 $PID
