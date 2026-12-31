#!/usr/bin/env bash
# Клавіатура в СПРАВЖНЬОМУ Android WebView: емулятор, хост із логікою вебвʼю Telegram (Main.java), водій (drive.py).
#   API=36 SIZES="1080x2424@420 720x1280@320" RUNS="out-head:edit,rent,search" bash tests/android/run.sh
# Без Gradle: застосунок — один файл, а збірка — пʼять команд SDK, що вже стоїть на раннері.
# Журнали й відео — у лог завдання (base64), як у tests/ios; розпаковує tests/keyboard/fetch.py.
set -uo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
: "${API:?}" "${SIZES:?}" "${RUNS:?}"
OUT=${OUT:-/tmp/kb-android}; mkdir -p "$OUT"
SDK=${ANDROID_HOME:-/usr/local/lib/android/sdk}
export ANDROID_AVD_HOME="$HOME/.android/avd"; mkdir -p "$ANDROID_AVD_HOME"
PATH="$SDK/emulator:$SDK/platform-tools:$(ls -d "$SDK"/cmdline-tools/*/bin | sort -V | tail -1):$PATH"
step() { echo "::group::$1"; }
end() { echo "::endgroup::"; }

step "збірка хоста"
BT=$(ls -d "$SDK"/build-tools/* | sort -V | tail -1)
JAR=$(ls "$SDK"/platforms/android-35/android.jar 2>/dev/null || ls "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)
echo "$BT · $JAR"
( set -e
  cp AndroidManifest.xml Main.java "$OUT/"; cd "$OUT"; rm -rf cls dex; mkdir cls dex
  "$BT/aapt2" link -o base.apk -I "$JAR" --manifest AndroidManifest.xml --min-sdk-version 30 --target-sdk-version 35
  javac --release 11 -Xlint:-options -cp "$JAR" -d cls Main.java
  "$BT/d8" --min-api 30 --lib "$JAR" --output dex $(find cls -name '*.class')
  (cd dex && zip -q ../base.apk classes.dex)
  "$BT/zipalign" -f 4 base.apk aligned.apk
  [ -f k.jks ] || keytool -genkeypair -keystore k.jks -storepass android -keypass android -alias a -dname CN=kb -keyalg RSA -validity 100
  "$BT/apksigner" sign --ks k.jks --ks-pass pass:android --out kb.apk aligned.apk
) || exit 1
ls -la "$OUT/kb.apk"
end

step "емулятор"
sdkmanager --list 2>/dev/null | grep -oE 'system-images;android-(3[4-9]|4)[^ |]*;google_apis;x86_64' | sort -uV | tr '\n' ' '; echo
IMG="system-images;android-$API;google_apis;x86_64"
yes 2>/dev/null | sdkmanager --install emulator platform-tools "$IMG" 2>&1 | grep -v '^\[' | tail -5
echo no | avdmanager create avd -f -n kb -k "$IMG" -d pixel_6 2>&1 | tail -2
# Без цього емулятор вважає, що до телефона підʼєднана справжня клавіатура, і екранної не показує.
sed -i '/^hw.keyboard=/d' "$ANDROID_AVD_HOME/kb.avd/config.ini"; echo 'hw.keyboard=no' >> "$ANDROID_AVD_HOME/kb.avd/config.ini"
emulator -avd kb -no-window -gpu swiftshader_indirect -noaudio -no-boot-anim -no-snapshot -camera-back none -camera-front none -memory 4096 -cores 4 > "$OUT/emu.log" 2>&1 &
EMU=$!
timeout 60 adb wait-for-device
for i in $(seq 1 150); do [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && break; sleep 2; done
[ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] || { tail -30 "$OUT/emu.log"; exit 1; }
sleep 10
adb shell settings put secure show_ime_with_hard_keyboard 1
adb shell settings put system show_touches 1
adb shell settings put global stay_on_while_plugged_in 7
adb shell input keyevent 82
adb shell ime list -s
adb install -r "$OUT/kb.apk"
adb reverse tcp:3000 tcp:3000
end

RC=0; NAMES=""
for SIZE in $SIZES; do
  WH=${SIZE%@*}; DPI=${SIZE#*@}
  adb shell wm size "$WH"; adb shell wm density "$DPI"; sleep 4
  for R in $RUNS; do
    WEB=${R%%:*}
    for SC in $(echo "${R#*:}" | tr ',' ' '); do
      N="${WEB}_${WH}_${SC}"; NAMES="$NAMES $N"
      step "$N"
      : > "$OUT/$N.log"
      node "$ROOT/tests/keyboard/mock-server.mjs" "$ROOT/$WEB" 3000 "$OUT/$N.log" & SRV=$!
      sleep 1
      adb shell screenrecord --size "$(( ${WH%x*} / 2 ))x$(( ${WH#*x} / 2 ))" --bit-rate 3000000 --time-limit 170 /sdcard/kb.mp4 > /dev/null 2>&1 & REC=$!
      sleep 1
      # Прод (out-main) — для порівняння: дефекти там очікувані й завдання не валять.
      python3 drive.py "$OUT/$N.log" "$SC" || { [ "$WEB" = out-head ] && RC=1; }
      adb shell pkill -INT screenrecord; wait $REC 2>/dev/null; sleep 1
      adb pull /sdcard/kb.mp4 "$OUT/$N.raw.mp4" | tail -1
      adb shell am force-stop app.prostir.kb
      kill $SRV; wait $SRV 2>/dev/null
      python3 "$ROOT/tests/keyboard/analyze.py" "$OUT/$N.log"
      end
    done
  done
done
kill $EMU

step "відео"
python3 -m venv "$OUT/v" && "$OUT/v/bin/pip" -q install imageio-ffmpeg 2>&1 | tail -1
FF=$("$OUT/v/bin/python" -c 'import imageio_ffmpeg as f; print(f.get_ffmpeg_exe())')
for T in $NAMES; do
  "$FF" -v error -y -i "$OUT/$T.raw.mp4" -vf "scale=390:-2" -fps_mode passthrough -c:v libx264 -preset slow -crf 29 -pix_fmt yuv420p -an "$OUT/$T.mp4"
  gzip -9 -k -f "$OUT/$T.log"; ls -la "$OUT/$T.mp4" "$OUT/$T.log.gz"
done
end
for T in $NAMES; do
  for f in "$OUT/$T.mp4" "$OUT/$T.log.gz"; do
    [ -f "$f" ] || continue
    echo "<<<FILE android_$API/$(basename "$f")"
    base64 < "$f" | fold -w 3000
    echo ">>>FILE"
  done
done
exit $RC
