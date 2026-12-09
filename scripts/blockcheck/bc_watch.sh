#!/usr/bin/env bash
# bc_watch.sh — разведка ТСПУ с помощью blockcheck2 (zapret2). Работает на сервере, ставится bc_install.sh.
#
# Для каждой цели из /etc/bc-watch/targets.conf запускает blockcheck2 в пакетном режиме с коротким
# набором стратегий (тест vpnwatch) и сводит результат в одну строку на цель и протокол:
#   OK          — открывается без обхода;
#   DPI         — без обхода не открывается, но одна из стратегий помогла (блок по содержимому: SNI, протокол);
#   БЛОК        — TCP-соединение есть, но ни одна стратегия не помогла (частичный блок по IP / белый список);
#   ПОРТ-ЗАКРЫТ — не проходит даже TCP-рукопожатие (полный блок IP или порта);
#   НЕТ-ОТВЕТА  — curl сдался сразу (DNS, нет маршрута).
# Сравнивает с прошлым прогоном. Если что-то поменялось и NOTIFY=1, кладёт текст в outbox vpn-monitor,
# а тот отправит его в Telegram через живой путь к выходу.
#
# Запуск:  bc_watch.sh            — обычный прогон (таймер bc-watch.timer)
#          bc_watch.sh --print    — то же и вывести сводку
# Результаты: /var/lib/bc-watch/latest.txt, полные логи — /var/lib/bc-watch/runs/<время>/
set -u
Z=/opt/zapret2
CONF=${BC_CONF:-/etc/bc-watch/targets.conf}
ENVF=/etc/bc-watch/bc-watch.env
DATA=${BC_DATA:-/var/lib/bc-watch}
OUTBOX=/var/lib/vpn-monitor/outbox
KEEP_RUNS=30
NOTIFY=0
HOST_LABEL=$(hostname)
EXCLUDE_IPS=""
[ -f "$ENVF" ] && . "$ENVF"

exec 9>/run/bc-watch.lock
flock -n 9 || { echo "уже идёт другой прогон"; exit 0; }

ts=$(date +%Y%m%d-%H%M)
run="$DATA/runs/$ts"
mkdir -p "$run"
sum="$run/summary.txt"
: > "$sum"

verdict_line() {
	# $1 target  $2 proto  $3 class  $4 detail
	printf '%-28s %-6s %-12s %s\n' "$1" "$2" "$3" "$4" >> "$sum"
}

proto_fn() {
	case "$1" in
		http) echo curl_test_http ;;
		tls12) echo curl_test_https_tls12 ;;
		tls13) echo curl_test_https_tls13 ;;
		quic) echo curl_test_http3 ;;
	esac
}

curl_reason() {
	case "$1" in
		6) echo "DNS не разрешился" ;;
		7) echo "соединение отклонено" ;;
		28) echo "зависает (таймаут)" ;;
		35) echo "TLS оборван/сброшен" ;;
		52) echo "пустой ответ" ;;
		55|56) echo "соединение сброшено (RST)" ;;
		60) echo "чужой сертификат" ;;
		*) echo "curl $1" ;;
	esac
}

analyze() {
	# $1 target  $2 proto  $3 log
	local t="$1" p="$2" log="$3" fn line val port_info code reason
	fn=$(proto_fn "$p")
	line=$(awk '/^\* SUMMARY/{f=1;next} f' "$log" | grep -F "$fn ipv4 ${t%%/*} :" | head -1)
	val=${line#* : }
	# код curl при попытке без обхода
	code=$(awk -v h="* $fn ipv4 ${t%%/*}" '$0==h{f=1;next} f&&/UNAVAILABLE code=/{sub(/.*code=/,"");print $1;exit} f&&/^\* /{exit}' "$log")
	reason=""; [ -n "$code" ] && reason=$(curl_reason "$code")
	# порт: для quic не проверяется
	port_info=""
	if [ "$p" != quic ]; then
		local port=443; [ "$p" = http ] && port=80
		local blk ok bad
		blk=$(awk -v h="* port block tests ipv4 ${t%%/*}:$port" '$0==h{f=1;next} f&&/^$/{if(n)exit;next} f{print;n++}' "$log")
		ok=$(printf '%s\n' "$blk" | grep -c ' connects$')
		bad=$(printf '%s\n' "$blk" | grep -c 'does not connect')
		[ "$ok$bad" != 00 ] && port_info="tcp:$port открыт $ok/$((ok+bad))"
		if [ "$ok" = 0 ] && [ "$bad" -gt 0 ]; then
			verdict_line "$t" "$p" "ПОРТ-ЗАКРЫТ" "SYN без ответа ($port_info)"
			return
		fi
	fi
	case "$val" in
		"working without bypass") verdict_line "$t" "$p" "OK" "$port_info" ;;
		*"not working") verdict_line "$t" "$p" "БЛОК" "${reason:+$reason; }обход не помог${port_info:+; $port_info}" ;;
		"test aborted"*) verdict_line "$t" "$p" "НЕТ-ОТВЕТА" "${val##*curl code }" ;;
		nfqws2*) verdict_line "$t" "$p" "DPI" "${reason:+$reason; }помогло: ${val#nfqws2 }" ;;
		*) verdict_line "$t" "$p" "?" "нет итога в логе (таймаут прогона?)" ;;
	esac
}

while read -r t rest; do
	case "$t" in ""|\#*) continue ;; esac
	rest=${rest%%#*}
	protos=""; extra=()
	for w in $rest; do
		case "$w" in
			http|tls12|tls13|quic) protos="$protos $w" ;;
			*=*) extra+=("$w") ;;
		esac
	done
	host=${t%%/*}
	ips=$(getent ahostsv4 "$host" | awk '{print $1}' | sort -u)
	skip=""
	for ip in $ips; do
		for x in $EXCLUDE_IPS; do [ "$ip" = "$x" ] && skip=$ip; done
	done
	if [ -n "$skip" ]; then
		for p in $protos; do verdict_line "$t" "$p" "ПРОПУЩЕН" "$skip в EXCLUDE_IPS"; done
		continue
	fi
	en() { case " $protos " in *" $1 "*) echo 1 ;; *) echo 0 ;; esac; }
	log="$run/$(echo "$t" | tr '/:' '__').log"
	env BATCH=1 TEST=vpnwatch DOMAINS="$t" IPVS=4 SCANLEVEL=quick REPEATS=2 \
		ENABLE_HTTP=$(en http) ENABLE_HTTPS_TLS12=$(en tls12) ENABLE_HTTPS_TLS13=$(en tls13) ENABLE_HTTP3=$(en quic) \
		CURL="$Z/curl" CURL_OPT=-k CURL_MAX_TIME=4 CURL_MAX_TIME_QUIC=4 SKIP_DNSCHECK=1 \
		"${extra[@]}" \
		timeout 1500 nice -n 10 "$Z/blockcheck2.sh" < /dev/null > "$log" 2>&1
	for p in $protos; do analyze "$t" "$p" "$log"; done
done < "$CONF"

# сравнение с прошлым прогоном: ключ = цель + протокол + класс
prev="$DATA/latest.txt"
changes=""
if [ -f "$prev" ]; then
	while read -r t p cls _; do
		old=$(awk -v t="$t" -v p="$p" '$1==t&&$2==p{print $3; exit}' "$prev")
		[ "$old" = "?" ] || [ "$cls" = "?" ] && continue
		[ -n "$old" ] && [ "$old" != "$cls" ] && changes="$changes
$t $p: $old → $cls"
	done < "$sum"
fi
cp "$sum" "$prev"
{ echo "прогон $ts на $HOST_LABEL"; [ -n "$changes" ] && echo "изменения:$changes" || echo "без изменений"; } > "$run/changes.txt"

if [ -n "$changes" ] && [ "$NOTIFY" = 1 ] && [ -d "$OUTBOX" ]; then
	printf 'ТСПУ (blockcheck2, %s)%s\n\nсводка: /var/lib/bc-watch/latest.txt\n' "$HOST_LABEL" "$changes" > "$OUTBOX/bc-$ts.txt"
fi

ls -1d "$DATA"/runs/* 2>/dev/null | head -n -$KEEP_RUNS | xargs -r rm -rf
[ "${1:-}" = --print ] && { cat "$sum"; cat "$run/changes.txt"; }
exit 0
