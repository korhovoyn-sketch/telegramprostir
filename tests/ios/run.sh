#!/usr/bin/env bash
# Один пристрій × одна збірка: зібрати хост, пройти сценарії в симуляторі, зняти відео, віддати журнал.
#   DEVICE="iPhone 17e" OS="26.5" WEB=out-head TESTS="testRent testSwitch:lite" bash tests/ios/run.sh
# Сценарій:режим — `testSwitch:lite` (без блюру й анімацій, див. tests/keyboard/page.js); `#2` — той самий ще раз.
# Відео й журнал друкуються в лог завдання (base64 між маркерами): сховище артефактів із робочого
# середовища Claude недоступне, а логи — доступні. Розпаковує tests/keyboard/fetch.py.
set -uo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
: "${DEVICE:?}" "${OS:?}" "${WEB:?}"
TESTS=${TESTS:-"testRent testEdit"}
OUT=${OUT:-/tmp/kb-$RANDOM}; mkdir -p "$OUT"
TAG="$(echo "${DEVICE}_${OS}_${WEB}" | tr ' ()' '___')"
step() { echo "::group::$1"; }
end() { echo "::endgroup::"; }
# Раннер буває таким повільним, що xcodebuild висить чверть години ПІСЛЯ пройденого тесту. Межа — на кожен крок, а
# журнал друкується одразу за сценарієм: інакше завдання, що вийшло за час, згорає разом з усім, що вже знято.
limit() { perl -e 'alarm shift @ARGV; exec @ARGV' "$@"; }
give() { echo "<<<FILE $TAG/$(basename "$1")"; base64 < "$1" | fold -w 3000; echo ">>>FILE"; }

step "симулятор"
xcodebuild -version
UDID=$(xcrun simctl list devices available -j | DEVICE="$DEVICE" OS="$OS" python3 -c '
import json,os,sys
d=json.load(sys.stdin)["devices"]; os_=os.environ["OS"]; name=os.environ["DEVICE"]
for rt,devs in sorted(d.items(), reverse=True):
    v=rt.split("iOS-")[-1].replace("-",".") if "iOS-" in rt else ""
    if not (v==os_ or v.startswith(os_+".")): continue
    for x in devs:
        if x["name"]==name: print(x["udid"]); sys.exit()
')
if [ -z "$UDID" ]; then
  RT=$(xcrun simctl list runtimes -j | OS="$OS" python3 -c 'import json,os,sys
for r in json.load(sys.stdin)["runtimes"]:
    if r.get("isAvailable") and r["identifier"].split(".")[-1].startswith("iOS") and (r["version"]==os.environ["OS"] or r["version"].startswith(os.environ["OS"]+".")): print(r["identifier"]); break')
  UDID=$(xcrun simctl create kb "$DEVICE" "$RT") || { xcrun simctl list devicetypes; xcrun simctl list runtimes; exit 1; }
fi
echo "UDID=$UDID"
defaults write com.apple.iphonesimulator ConnectHardwareKeyboard -bool false
# Налаштування пишемо на ЗАВАНТАЖЕНОМУ пристрої і перезавантажуємо: записане до першого старту стирає
# його власна ініціалізація. Українська клавіатура, як у власника; без підказки «проведіть пальцем».
xcrun simctl boot "$UDID" || true
xcrun simctl bootstatus "$UDID" -b | tail -1
D="xcrun simctl spawn $UDID defaults write"
$D "Apple Global Domain" AppleLanguages -array uk-UA en-US
$D "Apple Global Domain" AppleLocale -string uk_UA
$D "Apple Global Domain" AppleKeyboards -array "uk_UA@sw=Ukrainian;hw=Automatic" "en_US@sw=QWERTY;hw=Automatic" "emoji@sw=Emoji"
$D com.apple.keyboard.preferences DidShowContinuousPathIntroduction -bool true
$D com.apple.Preferences UIKeyboardDidShowInternationalInfoIntroduction -bool true
xcrun simctl shutdown "$UDID"; sleep 2; xcrun simctl boot "$UDID"
end

step "збірка хоста"
if ! command -v xcodegen >/dev/null; then
  curl -sSL -o "$OUT/xg.zip" https://github.com/yonaskolb/XcodeGen/releases/latest/download/xcodegen.zip && unzip -q "$OUT/xg.zip" -d "$OUT/xg"
  XG="$OUT/xg/xcodegen/bin/xcodegen"
else XG=xcodegen; fi
"$XG" generate --quiet
xcrun simctl bootstatus "$UDID" -b | tail -2
xcodebuild build-for-testing -project KbHost.xcodeproj -scheme KbHost -destination "id=$UDID" -derivedDataPath "$OUT/dd" > "$OUT/build.log" 2>&1
RC=$?; grep -E "error:|BUILD|TEST BUILD" "$OUT/build.log" | head -40
[ $RC -eq 0 ] || { tail -40 "$OUT/build.log"; exit 1; }
end

step "сценарії"
node ../keyboard/mock-server.mjs "$ROOT/$WEB" 3000 "$OUT/kb.log" & SRV=$!
sleep 1
NAMES=""
for RUN in $TESTS; do
  SPEC=${RUN%%#*}; T=${SPEC%%:*}; OPTS=""; [ "$SPEC" != "$T" ] && OPTS=${SPEC#*:}
  N=$(echo "$RUN" | tr ':,#' '___'); NAMES="$NAMES $N"
  : > "$OUT/kb.log"
  xcrun simctl io "$UDID" recordVideo --codec=h264 --force "$OUT/$N.mov" > "$OUT/rec.log" 2>&1 & REC=$!
  sleep 2
  run_test() {
    TEST_RUNNER_KB_OPTS="$OPTS" limit 300 xcodebuild test-without-building -project KbHost.xcodeproj -scheme KbHost -destination "id=$UDID" -derivedDataPath "$OUT/dd" \
      -only-testing:"KbUITests/KeyboardUITests/$T" > "$OUT/test.log" 2>&1
    grep -E "error|failed|passed|Test Case" "$OUT/test.log" | tail -12
  }
  run_test
  # Сторінка не відкрилась узагалі (падає процес вебвʼю) або симулятор не прийняв тап — на раннері таке буває. Одна
  # повторна спроба, і журнал каже, що це було: рядки CRASH/NAVFAIL/JSERROR.
  if grep -qE "екран не відкрився|Failed to synthesize|does not have a process" "$OUT/test.log"; then
    echo "::warning::$N: ще раз — $(grep -oE "екран не відкрився|Failed to synthesize[^.]*|does not have a process" "$OUT/test.log" | head -1) $(grep -E ' (CRASH|NAVFAIL|JSERROR) ' "$OUT/kb.log" | head -3 | cut -c1-200)"
    : > "$OUT/kb.log"; run_test
  fi
  sleep 1
  kill -INT $REC; wait $REC 2>/dev/null
  cp "$OUT/kb.log" "$OUT/$N.log"
  ls -la "$OUT/$N.mov" "$OUT/$N.log"
  gzip -9 -c "$OUT/$N.log" > "$OUT/$N.log.gz"; give "$OUT/$N.log.gz"
done
kill $SRV
end

step "відео"
python3 -m venv "$OUT/v" && "$OUT/v/bin/pip" -q install imageio-ffmpeg 2>&1 | tail -1
FF=$("$OUT/v/bin/python" -c 'import imageio_ffmpeg as f; print(f.get_ffmpeg_exe())')
for T in $NAMES; do
  limit 180 "$FF" -v error -y -i "$OUT/$T.mov" -vf "scale=390:-2" -fps_mode passthrough -c:v libx264 -preset veryfast -crf 27 -pix_fmt yuv420p -an "$OUT/$T.mp4" \
    && ls -la "$OUT/$T.mp4" && give "$OUT/$T.mp4"
done
end
