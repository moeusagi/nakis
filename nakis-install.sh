#!/usr/bin/env bash
[ -n "${BASH_VERSION:-}" ] || { echo "请用 bash 运行本脚本：bash $0（Alpine 请先 apk add bash）" >&2; exit 1; }
# nakis 服务端一键脚本（只管服务端；客户端请用支持 nakis:// 链接的图形客户端导入）
#
# 用法：
#   bash nakis-install.sh                  没装过就走安装向导，装过就进管理菜单
#   nakisctl <命令>                         安装后会把自己复制成 nakisctl，之后直接用它
#   nakisctl                               不带参数：没安装就安装，装过就打开菜单
#
# 常用命令：
#   install      安装 / 重装：拉源码、编译、向导配置、启动服务
#   config       重新配置（每一项都显示当前值，回车保持不变；高级项可选）
#   link|links|sub  显示分享链接与订阅文本（nakis://… 与 base64）
#   detail       查看完整细节：传输、安全、证书 / 密钥指纹、性能参数、文件与端口
#   status       状态摘要（服务、版本、传输、地址、最近日志）
#   check        完整体检：配置校验、服务、端口、证书 / 密钥、防火墙、BBR、资源
#   firewall     尝试在 ufw / firewalld 放行当前 TCP 端口
#   transport [tcp|nudp]  切换传输方式（不改地址等其它设置；切换后自动重建链接）
#   decode <LINK> [FILE]  把 nakis:// 链接解析成 client.json（FILE 可保存）
#   nodes <FILE|URL> [-n N]  查看订阅节点；-n N 输出第 N 个节点的 client.json
#   rotate-key   重新生成 NUDP 预共享密钥（仅 NUDP 模式；旧链接立刻失效）
#   timesync     检查并配置系统校时服务（NUDP 依赖服务端时钟；搭建 NUDP 时会自动调用）
#   start | stop | restart | status
#   logs [-f]    查看日志，-f 持续跟随
#   update       拉最新源码并重新编译，保留全部配置
#   uuid         重新生成 uuid（旧链接立刻失效）
#   cert         重新生成自签证书（旧链接里的指纹会失效）
#   ech          重新生成 ECH 密钥
#   sync-cert    把你自己的证书重新复制进来（续期之后用）
#   tune         手动执行系统调优（2G Swap + BBR 参数）
#   uninstall [-y]  卸载（-y 不再确认）
#   menu         打开管理菜单
#
# 无人值守：任何设置项都可以用 NAKIS_<名字> 环境变量给出，环境变量优先且不再询问：
#   NAKIS_HOSTS=1.2.3.4,vpn.example.com  客户端连接地址（多个用逗号隔开，每个出一条链接）
#   NAKIS_PORT=8443          监听端口            NAKIS_PUBLIC_PORT=443  对外端口（端口转发时才需要）
#   NAKIS_BIND=0.0.0.0       监听地址            NAKIS_UUID=<uuid>      不给就随机生成
#   NAKIS_NODE_NAME=nakis    客户端里显示的节点名
#   NAKIS_TRANSPORT=tcp|nudp  传输方式（默认 tcp；nudp = UDP over TCP + PSK，搭建时会自动配置校时服务）
#   NAKIS_NUDP_KEY=<base64>   NUDP 预共享密钥（32 字节标准 base64；不给自动生成）
#   NAKIS_TLS_MODE=self|own   TCP 加密方式      NAKIS_CERT_SRC=<证书> NAKIS_KEY_SRC=<私钥>
#   NAKIS_SNI=<名字>         链接里的 sni         NAKIS_ECH=0|1  NAKIS_ECH_PUBLIC=<外层 SNI>
#   NAKIS_DOH=<https://...>  逗号分隔的自定义 DoH（服务端解析目标域名用；空=内置）
#   NAKIS_LOG_LEVEL=debug|info|warn|error
#   NAKIS_MAX_STREAMS=1024   每 carrier 最大并发流
#   NAKIS_WINDOW=262144      单流初始窗口          NAKIS_MAX_WINDOW=8388608  单流窗口上限
#   NAKIS_SEND_PACK=32768    聚包批次上限（仅 TCP） NAKIS_SEND_TAIL=512      尾包阈值（仅 TCP）
#   NAKIS_SHAPE_UP='[[120,300],[600,1200]]'  上行整形范围 JSON（仅 TCP，最多 8 组）
# 其他：
#   NAKIS_YES=1          不提问，全部用环境变量 / 当前值 / 默认值
#   NAKIS_ADVANCED=1     交互时直接进入高级参数（否则先问你是否要调高级项）
#   NAKIS_REPO / NAKIS_BRANCH / NAKIS_GH_PROXY / NAKIS_GO_VERSION
#   NAKIS_HOME=<目录>    强制使用「普通用户」布局，全部装进这个目录
#   NAKIS_TUNE=0         安装时跳过系统调优（默认会做）

set -u
set -o pipefail

REPO_URL="${NAKIS_REPO:-https://github.com/n-yarvex/nakis.git}"
BRANCH="${NAKIS_BRANCH:-main}"
GO_VER="${NAKIS_GO_VERSION:-1.24.7}"

SELF="${BASH_SOURCE[0]:-$0}"

if [ -t 1 ]; then
  C_R=$'\033[31m'; C_G=$'\033[32m'; C_Y=$'\033[33m'; C_B=$'\033[36m'; C_D=$'\033[2m'; C_0=$'\033[0m'
else
  C_R=; C_G=; C_Y=; C_B=; C_D=; C_0=
fi
say()  { printf '%s\n' "${C_B}•${C_0} $*"; }
ok()   { printf '%s\n' "${C_G}✓${C_0} $*"; }
warn() { printf '%s\n' "${C_Y}!${C_0} $*" >&2; }
die()  { printf '%s\n' "${C_R}✗ $*${C_0}" >&2; exit 1; }

# ---------------------------------------------------------------- 环境 ----

IS_TERMUX=0
if [ -n "${TERMUX_VERSION:-}" ] || [[ "${PREFIX:-}" == *com.termux* ]]; then IS_TERMUX=1; fi
UID_NOW=$(id -u)

if [ -n "${NAKIS_HOME:-}" ]; then
  LAYOUT=user; BASE=$NAKIS_HOME
elif [ "$IS_TERMUX" = 1 ] || [ "$UID_NOW" != 0 ]; then
  LAYOUT=user; BASE="${HOME:-/tmp}/.nakis"
else
  LAYOUT=system; BASE=
fi

if [ "$LAYOUT" = system ]; then
  CONF=/etc/nakis; BIN_DIR=/usr/local/bin; STATE=/var/lib/nakis; SRC=/var/lib/nakis/src; GO_ROOT=/usr/local/go
else
  CONF=$BASE/conf; BIN_DIR=$BASE/bin; STATE=$BASE/state; SRC=$BASE/src; GO_ROOT=$BASE/go
fi
BIN=$BIN_DIR/nakis
CTL=$BIN_DIR/nakisctl
SETTINGS=$CONF/settings.env
UNIT=nakis-server
UNIT_FILE=/etc/systemd/system/$UNIT.service

case "$(uname -m)" in
  x86_64|amd64) GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  armv7l|armv8l|armv6l|arm) GOARCH=armv6l ;;
  i386|i686) GOARCH=386 ;;
  *) GOARCH= ;;
esac

use_systemd() {
  [ "$LAYOUT" = system ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

# ---------------------------------------------------------------- 校验 ----

validate() {
  local kind=$1 v=$2
  case "$kind" in
    port)   [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -ge 1 ] && [ "$v" -le 65535 ] ;;
    uuid)   local u=${v//-/}; [[ "$u" =~ ^[0-9a-fA-F]{32}$ ]] ;;
    bool)   [ "$v" = true ] || [ "$v" = false ] ;;
    bit)    [ "$v" = 0 ] || [ "$v" = 1 ] ;;
    int:*)  local lo hi; IFS=: read -r _ lo hi <<<"$kind"
            [[ "$v" =~ ^[0-9]+$ ]] && [ "${#v}" -le 12 ] && [ "$v" -ge "$lo" ] && [ "$v" -le "$hi" ] ;;
    dur)    [[ "$v" =~ ^[0-9]+(\.[0-9]+)?(ms|s|m|h)$ ]] ;;
    level)  [ "$v" = debug ] || [ "$v" = info ] || [ "$v" = warn ] || [ "$v" = error ] ;;
    cc)     [[ "$v" =~ ^[a-z0-9_-]{1,15}$ ]] ;;
    host)   [[ "$v" =~ ^[A-Za-z0-9._:-]+$ ]] && [[ "$v" != *..* ]] ;;
    hosts)  local h; [ -n "$v" ] || return 1
            while IFS= read -r h; do validate host "$h" || return 1; done < <(tr ',' '\n' <<<"$v") ;;
    doh)    local d rest hostpart; while IFS= read -r d; do
              [ -n "$d" ] || return 1
              case "$d" in https://*) ;; *) return 1 ;; esac
              case "$d" in *'"'*|*'\'*|*'<'*|*'>'*|*'#'*|*[[:space:][:cntrl:]]*) return 1 ;; esac
              rest=${d#https://}
              case "$rest" in *'@'*) return 1 ;; esac
              hostpart=${rest%%/*}; hostpart=${hostpart%%\?*}
              [ -n "$hostpart" ] || return 1
              [[ "$hostpart" =~ [A-Za-z0-9] ]] || return 1
            done < <(tr ',' '\n' <<<"$v") ;;
    shape)  local rest inner pair a b n=0
            v=${v// /}
            if [ -z "$v" ] || [ "$v" = "[]" ]; then return 0; fi
            [[ "$v" == \[*\] ]] || return 1
            inner=${v#\[}; inner=${inner%\]}
            [[ "$inner" =~ ^(\[[0-9]+,[0-9]+\],?)+$ ]] || return 1
            [[ "$inner" != *, ]] || return 1
            while IFS= read -r pair; do
              a=${pair#\[}; a=${a%,*}; b=${pair##*,}; b=${b%\]}
              [[ "$a" =~ ^[0-9]+$ ]] && [[ "$b" =~ ^[0-9]+$ ]] || return 1
              [ "$a" -ge 1 ] && [ "$b" -ge "$a" ] && [ "$b" -le 16382 ] || return 1
              n=$((n + 1))
            done < <(grep -o '\[[0-9][0-9]*,[0-9][0-9]*\]' <<<"$v")
            [ "$n" -ge 1 ] && [ "$n" -le 8 ] ;;
    raw)    return 0 ;;
    bind)   local b=$v
            if [[ "$b" == \[*\] ]]; then b=${b#\[}; b=${b%\]}
            elif [[ "$b" == *\[* || "$b" == *\]* ]]; then return 1
            fi
            [ -n "$b" ] && [[ "$b" =~ ^[0-9A-Fa-f:.]+$ ]] ;;
    name)   [ "${#v}" -le 60 ] && [[ "$v" != *[\"\\\&\#\?%\$\`]* ]] && [[ "$v" =~ ^[^[:cntrl:]]+$ ]] ;;
    tls)    [ "$v" = self ] || [ "$v" = own ] ;;
    transport) [ "$v" = tcp ] || [ "$v" = nudp ] ;;
    nudpkey) [[ "$v" =~ ^[A-Za-z0-9+/]{43}=$ ]] && [ "$v" != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ] ;;
    file)   [ -f "$v" ] && [ -r "$v" ] ;;
    *)      return 1 ;;
  esac
}

# ---------------------------------------------------------------- 设置 ----

KEYS=(HOSTS PORT PUBLIC_PORT BIND UUID NODE_NAME TRANSPORT NUDP_KEY TLS_MODE CERT_SRC KEY_SRC SNI ECH ECH_PUBLIC DOH LOG_LEVEL MAX_STREAMS WINDOW MAX_WINDOW SEND_PACK SEND_TAIL SHAPE_UP)

set_defaults() {
  HOSTS=; PORT=8443; PUBLIC_PORT=; BIND=0.0.0.0; UUID=; NODE_NAME=nakis
  TRANSPORT=tcp; NUDP_KEY=; TLS_MODE=self; CERT_SRC=; KEY_SRC=; SNI=; ECH=0; ECH_PUBLIC=cloudflare-ech.com
  DOH=; LOG_LEVEL=info; MAX_STREAMS=1024; WINDOW=262144; MAX_WINDOW=8388608; SEND_PACK=32768; SEND_TAIL=512; SHAPE_UP=[]
}

kind_of() {
  case "$1" in
    HOSTS) echo hosts ;; PORT|PUBLIC_PORT) echo port ;; BIND) echo bind ;; UUID) echo uuid ;;
    NODE_NAME) echo name ;; TRANSPORT) echo transport ;; NUDP_KEY) echo nudpkey ;; TLS_MODE) echo tls ;; CERT_SRC|KEY_SRC) echo file ;; SNI|ECH_PUBLIC) echo host ;;
    ECH) echo bit ;; DOH) echo doh ;; MAX_STREAMS) echo int:1:8192 ;; WINDOW) echo int:16384:268435456 ;; MAX_WINDOW) echo int:16384:268435456 ;; SEND_PACK) echo int:1024:65535 ;; SEND_TAIL) echo int:0:65534 ;; SHAPE_UP) echo shape ;;
    LOG_LEVEL) echo level ;;
  esac
}

load_settings() {
  set_defaults
  [ -f "$SETTINGS" ] || return 0
  local k v line
  while IFS= read -r line; do
    case "$line" in ''|'#'*) continue ;; *=*) ;; *) continue ;; esac
    k=${line%%=*}
    v=${line#*=}
    [[ "$k" =~ ^[A-Z_]+$ ]] || continue
    case " ${KEYS[*]} " in *" $k "*) ;; *) continue ;; esac
    printf -v "$k" '%s' "$v"
  done <"$SETTINGS"
}

save_settings() {
  local k
  mk_conf_dir
  {
    echo "# nakisctl 的设置存档，请用 nakisctl config 修改"
    for k in "${KEYS[@]}"; do printf '%s=%s\n' "$k" "${!k}"; done
  } | write_file "$SETTINGS" 600
}

write_file() {
  local path=$1 mode=$2 tmp
  tmp="$path.tmp.$$"
  cat >"$tmp" && chmod "$mode" "$tmp" && mv -f "$tmp" "$path" || { rm -f "$tmp"; die "写入失败：$path"; }
}

mk_conf_dir() {
  mkdir -p "$CONF" "$STATE" || die "无法创建配置目录"
  if [ "$LAYOUT" = system ]; then chmod 755 "$STATE"; else chmod 700 "$CONF"; fi
}

# ---------------------------------------------------------------- 提问 ----

have_tty() { { : </dev/tty; } 2>/dev/null; }
interactive() { [ "${NAKIS_YES:-}" != 1 ] && have_tty; }

ADVANCED=${NAKIS_ADVANCED:-0}

env_set() { local n="NAKIS_$1"; [ -n "${!n+x}" ]; }

prompt() {
  local key=$1 text=$2 opt=${3:-} adv=${4:-} kind env val cur shown
  kind=$(kind_of "$key"); env="NAKIS_$key"; cur=${!key}
  if [ -n "${!env+x}" ]; then
    val=${!env}
    case "$kind" in hosts|doh|shape) val=${val// /} ;; esac
    if [ -z "$val" ] && [ "$opt" = opt ]; then printf -v "$key" '%s' ""; return 0; fi
    validate "$kind" "$val" || die "环境变量 $env 不合法：$val"
    printf -v "$key" '%s' "$val"; return 0
  fi
  if ! interactive; then return 0; fi
  if [ "$adv" = adv ] && [ "$ADVANCED" != 1 ]; then return 0; fi
  while :; do
    shown=$cur; [ -z "$shown" ] && shown="空"
    [ "$kind" = nudpkey ] && [ -n "$cur" ] && shown="已设置（回车保持不变，输入 - 重新生成）"
    read -r -p "  $text [${shown}]: " val </dev/tty || die "读取输入失败"
    val=${val#"${val%%[![:space:]]*}"}; val=${val%"${val##*[![:space:]]}"}
    if [ -z "$val" ]; then val=$cur; fi
    if [ "$val" = - ]; then val=; fi
    case "$kind" in hosts|doh|shape) val=${val// /} ;; esac
    if [ -z "$val" ]; then
      if [ "$opt" = opt ]; then printf -v "$key" '%s' ""; return 0; fi
      warn "这一项不能为空"; continue
    fi
    validate "$kind" "$val" || { warn "格式不对，请重新输入（$text）"; continue; }
    printf -v "$key" '%s' "$val"; return 0
  done
}

choose() {
  local key=$1 text=$2; shift 2
  local env="NAKIS_$key" val i n=$#
  if [ -n "${!env+x}" ]; then
    val=${!env}; validate "$(kind_of "$key")" "$val" || die "环境变量 $env 不合法：$val"
    printf -v "$key" '%s' "$val"; return 0
  fi
  interactive || return 0
  local opts=("$@")
  echo "  $text"
  for ((i = 0; i < n; i++)); do echo "    $((i + 1))) ${opts[$i]}"; done
  while :; do
    read -r -p "  请选择 [当前：${!key}]: " val </dev/tty || die "读取输入失败"
    [ -z "$val" ] && return 0
    if [[ "$val" =~ ^[0-9]+$ ]] && [ "$val" -ge 1 ] && [ "$val" -le "$n" ]; then
      val=$(sed 's/ .*//' <<<"${opts[$((val - 1))]}")
    fi
    validate "$(kind_of "$key")" "$val" && { printf -v "$key" '%s' "$val"; return 0; }
    warn "请输入编号"
  done
}

yesno() {
  local prompt=$1 def=${2:-y} val
  interactive || { [ "$def" = y ]; return; }
  read -r -p "$prompt [$([ "$def" = y ] && echo Y/n || echo y/N)]: " val </dev/tty || return 1
  val=${val:-$def}
  case "$val" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

pause() { interactive && { read -r -p "按回车继续…" _ </dev/tty || true; }; return 0; }

port_in_use() {
  local p=$1
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$p\$"
  elif command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$p\$"
  else
    return 1
  fi
}

port_open() { ( exec 3<>"/dev/tcp/$1/$2" ) 2>/dev/null; }

probe_hosts() {
  local h
  case "${BIND:-}" in
    ""|0.0.0.0) echo 127.0.0.1 ;;
    ::|"[::]") echo ::1; echo 127.0.0.1 ;;
    *) h=${BIND#\[}; echo "${h%\]}" ;;
  esac
}

listening() {
  local h
  while IFS= read -r h; do
    port_open "$h" "$PORT" && return 0
  done < <(probe_hosts)
  return 1
}

# ---------------------------------------------------------------- 依赖 ----

pkg_install() {
  if [ "$IS_TERMUX" = 1 ]; then
    pkg install -y "$@" || { pkg update -y >/dev/null 2>&1; pkg install -y "$@"; }
    return
  fi
  if [ "$UID_NOW" != 0 ]; then
    if command -v sudo >/dev/null 2>&1; then SUDO=sudo; else die "缺少依赖（$*），而且当前不是 root 也没有 sudo，请先手动安装它们再重试"; fi
  else SUDO=; fi
  if command -v apt-get >/dev/null 2>&1; then
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null 2>&1
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
  elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y "$@"
  elif command -v yum >/dev/null 2>&1; then $SUDO yum install -y "$@"
  elif command -v apk >/dev/null 2>&1; then $SUDO apk add --no-cache "$@"
  elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -Sy --noconfirm "$@"
  elif command -v zypper >/dev/null 2>&1; then $SUDO zypper --non-interactive install "$@"
  else die "不认识这个系统的包管理器，请手动安装：$*"
  fi
}
SUDO=

ensure_tools() {
  local need=() c
  for c in git curl tar; do command -v "$c" >/dev/null 2>&1 || need+=("$c"); done
  if [ ${#need[@]} -gt 0 ]; then
    say "安装依赖：${need[*]}"
    if [ "$IS_TERMUX" = 1 ]; then pkg_install "${need[@]}"; else pkg_install "${need[@]}" ca-certificates gzip; fi || die "依赖安装失败"
    for c in git curl tar; do command -v "$c" >/dev/null 2>&1 || die "$c 仍然不可用"; done
  fi
}

use_go_path() {
  if ! command -v go >/dev/null 2>&1 && [ -x "$GO_ROOT/bin/go" ]; then export PATH="$GO_ROOT/bin:$PATH"; fi
}

go_new_enough() {
  command -v go >/dev/null 2>&1 || return 1
  local v ma mi rest
  v=$(go env GOVERSION 2>/dev/null) || return 1
  v=${v#go}; v=${v%% *}
  ma=${v%%.*}; rest=${v#*.}; mi=${rest%%.*}; mi=${mi%%[!0-9]*}
  [[ "$ma" =~ ^[0-9]+$ ]] && [[ "$mi" =~ ^[0-9]+$ ]] || return 1
  [ "$ma" -gt 1 ] || { [ "$ma" -eq 1 ] && [ "$mi" -ge 24 ]; }
}

install_go_tarball() {
  [ -n "$GOARCH" ] || die "不支持的 CPU 架构：$(uname -m)，请自行安装 Go ≥ 1.24 后重试"
  [ "$(uname -s)" = Linux ] || die "自动安装 Go 只支持 Linux，请自行安装 Go ≥ 1.24 后重试"
  local file="go${GO_VER}.linux-${GOARCH}.tar.gz" tmp base got=0 want sum
  tmp=$(mktemp -d) || die "无法创建临时目录"
  for base in "https://go.dev/dl" "https://golang.google.cn/dl" "https://mirrors.aliyun.com/golang"; do
    say "下载 Go：$base/$file"
    if curl -fL --retry 3 --connect-timeout 15 -o "$tmp/$file" "$base/$file" && tar -tzf "$tmp/$file" >/dev/null 2>&1; then got=1; break; fi
    warn "这个源下载失败，换下一个"
  done
  [ "$got" = 1 ] || { rm -rf "$tmp"; die "Go 下载失败，请检查网络，或自行安装 Go ≥ 1.24 后重试"; }
  want=$(curl -fsSL --connect-timeout 10 "https://go.dev/dl/$file.sha256" 2>/dev/null | tr -d '[:space:]' | cut -c1-64)
  if [[ "$want" =~ ^[0-9a-f]{64}$ ]]; then
    if command -v sha256sum >/dev/null 2>&1; then sum=$(sha256sum "$tmp/$file" | cut -d' ' -f1)
    elif command -v shasum >/dev/null 2>&1; then sum=$(shasum -a 256 "$tmp/$file" | cut -d' ' -f1)
    else sum=; fi
    if [ -n "$sum" ] && [ "$sum" != "$want" ]; then rm -rf "$tmp"; die "Go 安装包校验失败（sha256 不一致），已中止"; fi
    [ -n "$sum" ] && ok "Go 安装包校验通过"
  else
    warn "没能取到官方校验值，跳过 sha256 校验（压缩包完整性已检查）"
  fi
  mkdir -p "$(dirname "$GO_ROOT")" && rm -rf "$GO_ROOT" && tar -C "$(dirname "$GO_ROOT")" -xzf "$tmp/$file" || { rm -rf "$tmp"; die "解压 Go 失败"; }
  rm -rf "$tmp"
  export PATH="$GO_ROOT/bin:$PATH"
}

TOOLCHAIN=local
ensure_go() {
  use_go_path
  if go_new_enough; then ok "Go 已就绪：$(go env GOVERSION)"; return; fi
  if [ "$IS_TERMUX" = 1 ]; then
    say "在 Termux 里安装 Go（pkg install golang）"
    pkg_install golang || die "Go 安装失败"
    if go_new_enough; then ok "Go 已就绪：$(go env GOVERSION)"; return; fi
    warn "Termux 仓库里的 Go 版本偏旧，编译时会让 Go 自己下载 1.24 工具链，需要能访问 proxy.golang.org"
    TOOLCHAIN=auto
    return
  fi
  say "安装 Go ${GO_VER}"
  install_go_tarball
  go_new_enough || die "Go 安装后仍不可用（需要 ≥ 1.24）"
  ok "Go 已就绪：$(go env GOVERSION)"
}

# ---------------------------------------------------------------- 拉取与编译 ----

fetch_source() {
  local url=$REPO_URL
  if [ -n "${NAKIS_GH_PROXY:-}" ]; then url="${NAKIS_GH_PROXY%/}/$REPO_URL"; fi
  export GIT_TERMINAL_PROMPT=0
  mkdir -p "$(dirname "$SRC")" "$STATE" || die "无法创建 $(dirname "$SRC")"
  if [ -d "$SRC/.git" ]; then
    say "更新源码：$url ($BRANCH)"
    if git -C "$SRC" fetch --depth 1 "$url" "$BRANCH" >/dev/null 2>&1 && git -C "$SRC" reset --hard FETCH_HEAD >/dev/null 2>&1; then
      return 0
    fi
    warn "更新失败，改为重新克隆"
  fi
  rm -rf "$SRC"
  say "克隆源码：$url ($BRANCH)"
  if ! git clone --depth 1 -b "$BRANCH" "$url" "$SRC" 2>"$STATE/clone.err"; then
    warn "$(tail -n 3 "$STATE/clone.err" 2>/dev/null)"
    rm -f "$STATE/clone.err"
    die "克隆失败。如果是网络问题，可以设置 NAKIS_GH_PROXY=https://ghfast.top/ 之类的加速前缀后重试；如果仓库是私有的，请先改成公开"
  fi
  rm -f "$STATE/clone.err"
}

build_binary() {
  # 源码在 nakis/ 子目录
  local src_dir="$SRC/nakis"
  [ -f "$src_dir/go.mod" ] || die "源码目录里没有 go.mod，仓库结构不对：$src_dir"
  local ver tmpbin
  ver=$(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo dev)
  tmpbin="$STATE/nakis.build.$$"
  say "编译中（第一次可能要一两分钟）…"
  if ! ( cd "$src_dir" && GOTOOLCHAIN=$TOOLCHAIN CGO_ENABLED=0 GOFLAGS=-buildvcs=false go build -trimpath -ldflags "-s -w -X main.version=$ver" -o "$tmpbin" . ); then
    rm -f "$tmpbin"
    die "编译失败，请把上面的错误信息发给作者"
  fi
  mkdir -p "$BIN_DIR" && install -m 0755 "$tmpbin" "$BIN" || { rm -f "$tmpbin"; die "安装二进制失败"; }
  rm -f "$tmpbin"
  "$BIN" version >/dev/null 2>&1 || die "编译出的程序无法运行"
  ok "已安装 $BIN （版本 $("$BIN" version 2>/dev/null)）"
}

install_self() {
  local from= fresh=${1:-}
  if [ "$fresh" = fresh ]; then
    if [ -f "$SRC/nakis-install.sh" ]; then from=$SRC/nakis-install.sh
    elif [ -f "$SRC/tool/nakis-install.sh" ]; then from=$SRC/tool/nakis-install.sh; fi
  fi
  if [ -z "$from" ]; then
    if [ -f "$SELF" ] && [ "$(basename "$SELF")" != bash ]; then from=$SELF
    elif [ -f "$SRC/nakis-install.sh" ]; then from=$SRC/nakis-install.sh
    elif [ -f "$SRC/tool/nakis-install.sh" ]; then from=$SRC/tool/nakis-install.sh; fi
  fi
  [ -n "$from" ] || return 0
  [ "$from" -ef "$CTL" ] && return 0
  [ -f "$CTL" ] && cmp -s "$from" "$CTL" && return 0
  local tmp="$CTL.new.$$"
  if mkdir -p "$BIN_DIR" && cp "$from" "$tmp" 2>/dev/null && chmod 0755 "$tmp" && mv -f "$tmp" "$CTL" 2>/dev/null; then
    return 0
  fi
  rm -f "$tmp"
  warn "管理脚本没能更新到 $CTL，请手动重新下载安装脚本"
  return 1
}

# ---------------------------------------------------------------- 生成材料 ----

new_uuid() {
  local u=
  if [ -r /proc/sys/kernel/random/uuid ]; then u=$(cat /proc/sys/kernel/random/uuid 2>/dev/null); fi
  if ! validate uuid "$u"; then
    local h; h=$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
    u="${h:0:8}-${h:8:4}-${h:12:4}-${h:16:4}-${h:20:12}"
  fi
  validate uuid "$u" || die "生成 uuid 失败"
  printf '%s' "$u"
}

detect_ip() {
  local u ip
  for u in https://api.ipify.org https://ipv4.icanhazip.com https://ifconfig.me/ip; do
    ip=$(curl -fsS4 -m 5 "$u" 2>/dev/null | tr -d '[:space:]')
    if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then printf '%s' "$ip"; return; fi
  done
}

make_cert() {
  local names=${HOSTS:-localhost}
  "$BIN" cert -name "$names" -out "$CONF" >/dev/null || die "生成证书失败"
  chmod 644 "$CONF/cert.pem"; chmod 600 "$CONF/key.pem"
  ok "已生成自签证书（${names}），链接里会带上它的指纹"
}

sync_own_cert() {
  validate file "$CERT_SRC" || die "证书文件读不了：$CERT_SRC"
  validate file "$KEY_SRC" || die "私钥文件读不了：$KEY_SRC"
  cp "$CERT_SRC" "$CONF/cert.pem" && cp "$KEY_SRC" "$CONF/key.pem" || die "复制证书失败"
  chmod 644 "$CONF/cert.pem"; chmod 600 "$CONF/key.pem"
  ok "已复制你的证书到 $CONF（续期后运行 nakisctl sync-cert 即可更新）"
}

make_ech() {
  "$BIN" ech -public-name "$ECH_PUBLIC" -out "$CONF" || die "生成 ECH 密钥失败"
  chmod 600 "$CONF/ech_keys.json"
  ok "已生成 ECH 密钥（外层 SNI：$ECH_PUBLIC）"
}

render_server_json() {
  local listen=$BIND doh= first=1 d ech_json=
  if [ "$ECH" = 1 ]; then
    ech_json=$(cat "$CONF/ech_keys.json" 2>/dev/null) && [ -n "$ech_json" ] || { warn "read ech_keys failed"; return 1; }
  fi
  if [[ "$listen" == \[*\] ]]; then listen=${listen#\[}; listen=${listen%\]}; fi
  [[ "$listen" == *:* ]] && listen="[$listen]"
  listen="$listen:$PORT"
  if [ -n "$DOH" ]; then
    while IFS= read -r d; do
      if [ "$first" = 1 ]; then doh="\"$d\""; first=0; else doh="$doh, \"$d\""; fi
    done < <(tr ',' '
' <<<"$DOH")
  fi
  if [ "$TRANSPORT" = nudp ]; then
    {
      echo "{"
      echo "  \"listen\": \"$listen\","
      echo "  \"uuid\": \"$UUID\","
      echo "  \"transport\": \"nudp\","
      echo "  \"nudp_key\": \"$NUDP_KEY\","
      echo "  \"doh\": [$doh],"
      echo "  \"log_level\": \"$LOG_LEVEL\","
      echo "  \"max_streams\": $MAX_STREAMS,"
      echo "  \"window\": $WINDOW,"
      echo "  \"max_window\": $MAX_WINDOW"
      echo "}"
    } | write_file "$CONF/server.json" 640
    return
  fi
  {
    echo "{"
    echo "  \"listen\": \"$listen\","
    echo "  \"uuid\": \"$UUID\","
    echo "  \"transport\": \"tcp\","
    echo "  \"doh\": [$doh],"
    echo "  \"log_level\": \"$LOG_LEVEL\","
    echo "  \"max_streams\": $MAX_STREAMS,"
    echo "  \"window\": $WINDOW,"
    echo "  \"max_window\": $MAX_WINDOW,"
    echo "  \"send_pack\": $SEND_PACK,"
    echo "  \"send_tail\": $SEND_TAIL,"
    echo "  \"shape_up\": ${SHAPE_UP:-[]},"
    echo "  \"tls_cert\": \"$CONF/cert.pem\","
    echo "  \"tls_key\": \"$CONF/key.pem\"$([ "$ECH" = 1 ] && echo ,)"
    if [ "$ECH" = 1 ]; then echo "  \"ech_keys\": $ech_json"; fi
    echo "}"
  } | write_file "$CONF/server.json" 640
}

# ---------------------------------------------------------------- 链接 ----

link_for_host() {
  local h=$1 sni=$SNI name=$NODE_NAME args=()
  local pubport=${PUBLIC_PORT:-$PORT}
  if [ "$(wc -w <<<"${HOSTS//,/ }")" -gt 1 ]; then name="$NODE_NAME $h"; fi
  if [ "$TRANSPORT" = nudp ]; then
    "$BIN" link -s "$CONF/server.json" -host "$h" -port "$pubport" -name "$name"
    return
  fi
  [ -n "$sni" ] || { [[ "$h" =~ ^[0-9.]+$ ]] || [[ "$h" == *:* ]] || sni=$h; }
  if [ -z "$sni" ] && [ "$ECH" = 1 ]; then sni=$ECH_PUBLIC; fi
  [ -n "$sni" ] && args+=(-sni "$sni")
  [ "$TLS_MODE" = own ] && args+=(-nopin)
  "$BIN" link -s "$CONF/server.json" -host "$h" -port "$pubport" ${args[@]+"${args[@]}"} -name "$name"
}

build_links() {
  [ -f "$CONF/server.json" ] || die "还没有配置，请先运行：nakisctl install"
  local h out=
  : >"$CONF/links.txt.new"
  while IFS= read -r h; do
    [ -n "$h" ] || continue
    out=$(link_for_host "$h" 2>&1) || { rm -f "$CONF/links.txt.new"; die "生成链接失败（地址 $h）：$out"; }
    echo "$out" >>"$CONF/links.txt.new"
  done < <(tr ',' '\n' <<<"$HOSTS")
  mv -f "$CONF/links.txt.new" "$CONF/links.txt"
  base64 <"$CONF/links.txt" | tr -d '\n' >"$CONF/sub.txt"
  chmod 600 "$CONF/links.txt" "$CONF/sub.txt"
}

show_links() {
  load_settings
  build_links
  echo
  echo "${C_B}分享链接${C_0}（复制到客户端「从剪贴板导入」即可）："
  echo
  cat "$CONF/links.txt"
  echo
  echo "${C_B}订阅文本${C_0}（base64，多个节点；放到任意静态网址，客户端订阅它）："
  echo
  cat "$CONF/sub.txt"; echo
  echo
  echo "${C_D}文件：$CONF/links.txt（明文链接）、$CONF/sub.txt（订阅文本）${C_0}"
  if [ "$TRANSPORT" = nudp ]; then
    echo "${C_D}NUDP：链接内含 PSK 密钥，请像密码一样保密；更换密钥后旧链接会立刻失效。${C_0}"
  else
    echo "${C_D}TCP：自签证书的指纹已写进链接；换地址或换证书后请重新复制链接。${C_0}"
  fi
  echo "${C_D}云服务器记得在安全组放行 TCP ${PUBLIC_PORT:-$PORT}（NUDP 也只用 TCP，无需放行 UDP）。${C_0}"
  echo
}

# ---------------------------------------------------------------- 向导 ----


# ---------------------------------------------------------------- 系统调优（2G Swap + BBR）----

tune_system() {
  [ "$LAYOUT" = system ] || { warn "系统调优仅支持 root 系统布局，已跳过"; return 0; }
  [ "$UID_NOW" = 0 ] || { warn "系统调优需要 root 权限，已跳过"; return 0; }
  [ "$(uname -s)" = Linux ] || { warn "系统调优仅支持 Linux，已跳过"; return 0; }

  local SWAP_FILE=/swap
  if [ ! -f "$SWAP_FILE" ] && ! swapon --show 2>/dev/null | grep -q "^${SWAP_FILE} "; then
    say "正在创建 2G Swap ..."
    swapoff -a 2>/dev/null || true
    if ! fallocate -l 2G "$SWAP_FILE" 2>/dev/null; then
      say "fallocate 不可用，改用 dd 创建 ..."
      dd if=/dev/zero of="$SWAP_FILE" bs=1M count=2048 status=progress 2>/dev/null || {
        warn "创建 Swap 失败，跳过"
        return 0
      }
    fi
    chmod 600 "$SWAP_FILE"
    mkswap "$SWAP_FILE" >/dev/null
    swapon -p 100 "$SWAP_FILE" && ok "已启用 2G Swap（优先级 100）" || warn "启用 Swap 失败"
  else
    ok "Swap 已存在或已启用，跳过创建"
  fi

  if ! grep -q "^${SWAP_FILE}[[:space:]]" /etc/fstab 2>/dev/null; then
    echo "${SWAP_FILE} swap swap defaults,pri=100 0 0" >> /etc/fstab
    ok "已写入 /etc/fstab"
  fi

  say "写入 BBR 与网络调优参数 ..."
  local sysctl_file=/etc/sysctl.d/99-nakis-tune.conf
  cat > "$sysctl_file" << 'EOF'
fs.file-max                     = 6815744
net.ipv4.tcp_max_syn_backlog    = 8192
net.core.somaxconn              = 8192
net.ipv4.tcp_tw_reuse           = 1
net.ipv4.tcp_abort_on_overflow  = 1
net.core.default_qdisc          = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_no_metrics_save    = 1
net.ipv4.tcp_ecn                = 0
net.ipv4.tcp_frto               = 0
net.ipv4.tcp_mtu_probing        = 0
net.ipv4.tcp_rfc1337            = 1
net.ipv4.tcp_sack               = 1
net.ipv4.tcp_fack               = 1
net.ipv4.tcp_window_scaling     = 1
net.ipv4.tcp_adv_win_scale      = 2
net.ipv4.tcp_moderate_rcvbuf    = 1
net.ipv4.tcp_fin_timeout        = 30
net.ipv4.tcp_rmem               = 4096 87380 67108864
net.ipv4.tcp_wmem               = 4096 65536 67108864
net.core.rmem_max               = 67108864
net.core.wmem_max               = 67108864
net.ipv4.udp_rmem_min           = 8192
net.ipv4.udp_wmem_min           = 8192
net.ipv4.ip_local_port_range    = 1024 65535
net.ipv4.tcp_timestamps         = 1
net.ipv4.conf.all.rp_filter     = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.ip_forward             = 1
net.ipv6.conf.all.forwarding    = 1
net.ipv6.conf.default.forwarding= 1
net.ipv4.conf.all.route_localnet= 1
EOF

  modprobe tcp_bbr 2>/dev/null || true
  sysctl --system >/dev/null 2>&1 || sysctl -p "$sysctl_file" >/dev/null 2>&1 || true

  local cc qdisc
  cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)
  qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo unknown)
  ok "内核参数已应用（拥塞控制：$cc，qdisc：$qdisc）"
}

# ---------------------------------------------------------------- 校时 ----

timesync_ok() {
  if command -v timedatectl >/dev/null 2>&1; then
    [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" = yes ] && return 0
  fi
  if command -v chronyc >/dev/null 2>&1; then
    chronyc -n tracking 2>/dev/null | grep -q '^Leap status[[:space:]]*:[[:space:]]*Normal' && return 0
  fi
  if command -v ntpq >/dev/null 2>&1; then
    ntpq -pn 2>/dev/null | grep -qE '^[[:space:]]*\*' && return 0
  fi
  return 1
}

ensure_timesync() {
  [ "${TRANSPORT:-}" = nudp ] || return 0
  [ "$(uname -s)" = Linux ] || return 0
  say "NUDP 依赖服务端时钟：正在检查并配置校时服务 ..."
  if timesync_ok; then
    ok "校时服务已在工作（系统时间已同步）"
    return 0
  fi

  local have_systemd=0 svc= unit=
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then have_systemd=1; fi
  if [ "$UID_NOW" = 0 ]; then SUDO=; else SUDO=${SUDO:-}; fi

  if command -v chronyd >/dev/null 2>&1; then
    svc=chrony; unit=chrony
  elif [ "$have_systemd" = 1 ] && command -v systemd-timesyncd >/dev/null 2>&1; then
    svc=systemd-timesyncd; unit=systemd-timesyncd
  elif command -v ntpd >/dev/null 2>&1; then
    svc=ntp; unit=ntp
  fi

  if [ -z "$svc" ]; then
    say "未发现校时服务，安装 chrony ..."
    if pkg_install chrony >/dev/null 2>&1 && command -v chronyd >/dev/null 2>&1; then
      svc=chrony; unit=chrony
    elif [ "$have_systemd" = 1 ] && pkg_install systemd-timesyncd >/dev/null 2>&1 && command -v systemd-timesyncd >/dev/null 2>&1; then
      svc=systemd-timesyncd; unit=systemd-timesyncd
    fi
  fi

  if [ -z "$svc" ]; then
    warn "没有可用的校时服务：NUDP 要求服务端时钟误差在约 2 分钟以内，请手动配置 NTP（chrony 或 systemd-timesyncd）"
    return 1
  fi

  if [ "$have_systemd" = 1 ]; then
    $SUDO systemctl enable "$unit" >/dev/null 2>&1 || true
    if ! $SUDO systemctl is-active --quiet "$unit" 2>/dev/null; then
      $SUDO systemctl start "$unit" >/dev/null 2>&1 || true
    fi
  else
    case "$svc" in
      chrony) pgrep -x chronyd >/dev/null 2>&1 || { command -v service >/dev/null 2>&1 && $SUDO service chrony start >/dev/null 2>&1 || true; } ;;
      ntp)    pgrep -x ntpd >/dev/null 2>&1 || { command -v service >/dev/null 2>&1 && $SUDO service ntp start >/dev/null 2>&1 || true; } ;;
    esac
  fi

  local i
  for i in 1 2 3 4 5; do
    timesync_ok && break
    sleep 1
  done
  if timesync_ok; then
    ok "校时服务已启用并同步（$svc）"
    return 0
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$unit" 2>/dev/null; then
    ok "校时服务已启用（$svc），首次同步可能要等几秒到几十秒"
    return 0
  fi
  warn "校时服务（$svc）没有正常运行；NUDP 依赖准确的系统时间，请手动检查，或稍后运行 nakisctl check"
  return 1
}

do_timesync() {
  if is_installed; then load_settings; fi
  TRANSPORT=nudp
  ensure_timesync || true
  if [ "$(uname -s)" = Linux ]; then
    command -v timedatectl >/dev/null 2>&1 && timedatectl status 2>/dev/null | sed -n '1,12p' || true
    command -v chronyc >/dev/null 2>&1 && chronyc -n tracking 2>/dev/null | sed -n '1,8p' || true
  fi
}

# ---------------------------------------------------------------- 细节工具 ----

hash_hex() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
  else
    printf '%s' "$1" | cksum | tr ' ' '-'
  fi
}

file_mode() {
  stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null || echo '?'
}

file_size() {
  if [ -r "$1" ]; then wc -c <"$1" | tr -d ' '; else echo '?'; fi
}

cert_field() {
  local opt=$1 file=${2:-$CONF/cert.pem}
  command -v openssl >/dev/null 2>&1 || return 1
  [ -r "$file" ] || return 1
  openssl x509 -in "$file" -noout "$opt" 2>/dev/null
}

cert_pin_hex() {
  local file=${1:-$CONF/cert.pem}
  command -v openssl >/dev/null 2>&1 || return 1
  [ -r "$file" ] || return 1
  openssl x509 -in "$file" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//' | tr -d ':' | tr 'A-F' 'a-f'
}

first_link_pin() {
  local line
  line=$(head -n 1 "$CONF/links.txt" 2>/dev/null) || return 0
  sed -n 's/.*[?&]pin=\([^&#]*\).*/\1/p' <<<"$line"
}

print_next_steps() {
  echo "${C_B}下一步${C_0}"
  echo "  1) 把上面的 nakis:// 链接复制到支持 nakis 链接的客户端（或导入订阅文本）。"
  echo "  2) 管理菜单：$CTL menu    状态：$CTL status    详细配置：$CTL detail    体检：$CTL check"
  echo "  3) 云服务器请在厂商控制台安全组放行 TCP ${PUBLIC_PORT:-$PORT}（NUDP 也只用 TCP，无需放行 UDP）。"
  echo "  4) 客户端连不上时先看日志：$CTL logs；再运行体检：$CTL check。"
  if [ "$TRANSPORT" = tcp ] && [ "$TLS_MODE" = self ]; then
    echo "  5) 自签证书指纹在链接里；换服务器地址后请重新运行 nakisctl link 并更新客户端。"
  elif [ "$TRANSPORT" = nudp ]; then
    echo "  5) 链接包含 NUDP 预共享密钥，请只发给可信的人；密钥在 $CONF/nudp.key（权限 600）。"
    echo "  6) NUDP 依赖服务端时钟（握手容差约 2 分钟），脚本已配置校时；排障可运行：nakisctl timesync / nakisctl check。"
  fi
  echo
}

# ---------------------------------------------------------------- 流程 ----

is_installed() { [ -x "$BIN" ] && [ -f "$CONF/server.json" ] && [ -f "$SETTINGS" ]; }

check_port_free() {
  local saved=
  saved=$(sed -n 's/^PORT=//p' "$SETTINGS" 2>/dev/null | head -n 1)
  while port_in_use "$PORT"; do
    # 如果占用者就是当前正在运行的 nakis 且端口没变，重启服务是正常操作。
    if server_alive && [ -n "$saved" ] && [ "$saved" = "$PORT" ]; then
      return 0
    fi
    warn "端口 $PORT 已被别的程序占用"
    if env_set PORT; then
      die "环境变量 NAKIS_PORT=$PORT 指定的端口已被占用，请换一个值后重试"
    fi
    if ! interactive; then
      die "端口 $PORT 已被占用，请设置 NAKIS_PORT=<可用端口> 后重试"
    fi
    prompt PORT "换一个监听端口"
  done
}

do_install() {
  ensure_tools
  ensure_go
  if [ "${NAKIS_TUNE:-1}" = 1 ]; then
    tune_system
  fi
  mk_conf_dir
  fetch_source
  build_binary
  install_self
  load_settings
  wizard 1
  check_port_free
  apply_config
  open_firewall "$PORT"
  restart_and_report
  show_links
  print_next_steps
}

do_config() {
  is_installed || die "还没有安装，请先运行：nakisctl install"
  load_settings
  wizard 0
  check_port_free
  apply_config
  open_firewall "$PORT"
  restart_and_report
  show_links
  print_next_steps
}

do_update() {
  is_installed || die "还没有安装，请先运行：nakisctl install"
  ensure_tools; ensure_go; fetch_source; build_binary
  install_self fresh || true
  load_settings
  apply_config
  restart_and_report
}

do_uuid() {
  is_installed || die "还没有安装"
  load_settings
  UUID=$(new_uuid)
  apply_config; restart_and_report; show_links
}

do_cert() {
  is_installed || die "还没有安装"
  load_settings
  [ "$TRANSPORT" = tcp ] || die "NUDP 模式不使用证书"
  [ "$TLS_MODE" = self ] || die "只有自签证书模式才需要重新生成（当前模式：$TLS_MODE）"
  FORCE_CERT=1 apply_config; restart_and_report; show_links
}

do_ech() {
  is_installed || die "还没有安装"
  load_settings
  [ "$TRANSPORT" = tcp ] || die "NUDP 模式不使用 ECH"
  [ "$ECH" = 1 ] || die "还没有启用 ECH，请先运行 nakisctl config"
  FORCE_ECH=1 apply_config; restart_and_report; show_links
}

do_sync_cert() {
  is_installed || die "还没有安装"
  load_settings
  [ "$TRANSPORT" = tcp ] || die "NUDP 模式不使用证书"
  [ "$TLS_MODE" = own ] || die "只有「自己的证书」模式需要同步（当前模式：$TLS_MODE）"
  apply_config; restart_and_report
}

do_rotate_key() {
  is_installed || die "还没有安装，请先运行：nakisctl install"
  load_settings
  [ "$TRANSPORT" = nudp ] || die "只有 NUDP 模式使用预共享密钥（当前是 TCP）。切换传输：nakisctl transport nudp"
  NUDP_KEY=
  apply_config
  restart_and_report
  show_links
  echo "${C_Y}旧链接里的密钥已经失效；请把上面新生成的链接发给所有客户端。${C_0}"
}

do_transport() {
  is_installed || die "还没有安装，请先运行：nakisctl install"
  load_settings
  local target=${1:-}
  if [ -z "$target" ]; then
    interactive || die "请指定：nakisctl transport tcp|nudp"
    choose TRANSPORT "选择要切换到的传输方式：" \
      "tcp 标准 TCP + TLS（兼容已有客户端，支持 ECH / SNI）" \
      "nudp UDP over TCP（PSK 双向认证，ChaCha20-Poly1305，密钥每 2 分钟轮换，基于时间窗口防重放；自动配置校时，无需证书）"
    target=$TRANSPORT
  fi
  validate transport "$target" || die "传输方式只能是 tcp 或 nudp"
  if [ "$target" = "$TRANSPORT" ]; then
    say "当前已经是 $target 传输；需要重建链接可运行 nakisctl link"
    return 0
  fi
  if [ "$target" = nudp ]; then
    NUDP_KEY=
    say "已切换到 NUDP：将自动生成新的预共享密钥，旧 TCP 链接失效。"
  else
    say "已切换到 TCP：旧 NUDP 链接和密钥文件将被清理（证书保留 / 缺失时自动生成）。"
  fi
  TRANSPORT=$target
  apply_config
  restart_and_report
  show_links
  if [ "$target" = nudp ]; then
    echo "${C_Y}提醒：客户端要使用支持 NUDP 的版本并导入上面新链接；链接里带密钥，请保密。${C_0}"
  else
    echo "${C_Y}提醒：TCP 链接里的证书指纹已更新；旧客户端需要重新导入新链接。${C_0}"
  fi
}

do_decode() {
  [ -x "$BIN" ] || die "还没有安装 nakis 程序，请先运行：nakisctl install"
  local link=${1:-} out=${2:-} dir tmp
  [ -n "$link" ] || die "用法：nakisctl decode <nakis://链接> [输出客户端配置文件]"
  if [ -z "$out" ]; then
    "$BIN" link -d "$link" || die "链接解析失败（确认是以 nakis:// 开头且没有断行）"
    return 0
  fi
  dir=$(dirname "$out")
  [ -d "$dir" ] || mkdir -p "$dir" || die "无法创建目录：$dir"
  tmp=$(mktemp "${out}.tmp.XXXXXX" 2>/dev/null || echo "${out}.tmp.$$")
  if ! ( umask 077; "$BIN" link -d "$link" >"$tmp" ); then
    rm -f "$tmp"
    die "链接解析失败（确认是以 nakis:// 开头且没有断行）"
  fi
  mv -f "$tmp" "$out" || { rm -f "$tmp"; die "无法写入：$out"; }
  chmod 600 "$out" 2>/dev/null || true
  ok "已解析并保存客户端配置：$out"
  say "用法：nakis client -c \"$out\"（客户端默认监听 127.0.0.1:1080）"
}

do_nodes() {
  [ -x "$BIN" ] || die "还没有安装 nakis 程序，请先运行：nakisctl install"
  local src= idx= usage="用法：nakisctl nodes [订阅文件|URL] [-n 节点序号]"
  if [ $# -eq 0 ]; then
    src="$CONF/sub.txt"
    [ -r "$src" ] || die "$usage（没有指定来源，也没找到 $src）"
  else
    case "$1" in
      -n)
        [ $# -eq 2 ] || die "$usage"
        src="$CONF/sub.txt"; [ -r "$src" ] || die "没有找到 $src，请给出订阅文件或 URL"
        idx=$2 ;;
      *)
        src=$1; shift
        if [ $# -eq 0 ]; then :
        elif [ "$1" = -n ] && [ $# -eq 2 ]; then idx=$2
        else die "$usage"; fi ;;
    esac
  fi
  if [ -n "$idx" ]; then
    [[ "$idx" =~ ^[1-9][0-9]*$ ]] || die "-n 需要从 1 开始的节点序号"
    "$BIN" sub -n "$idx" "$src"
  else
    "$BIN" sub "$src"
  fi
}

do_detail() {
  is_installed || die "还没有安装，请先运行：nakisctl install"
  load_settings
  echo "${C_B}Nakis 服务端详细配置${C_0}"
  echo
  echo "${C_B}布局与文件${C_0}"
  echo "  布局：$([ "$LAYOUT" = system ] && echo "系统服务（systemd 管理，/etc 与 /var/lib）" || echo "普通用户目录（$BASE）")"
  echo "  程序：$BIN"
  [ -x "$BIN" ] && echo "  版本：$("$BIN" version 2>/dev/null)"
  echo "  配置：$CONF/server.json"
  local f
  for f in "$CONF/settings.env" "$CONF/server.json" "$CONF/cert.pem" "$CONF/key.pem" "$CONF/ech_keys.json" "$CONF/nudp.key" "$CONF/links.txt" "$CONF/sub.txt"; do
    if [ -e "$f" ]; then
      printf '  文件：%-36s 大小 %s 字节  权限 %s\n' "$f" "$(file_size "$f")" "$(file_mode "$f")"
    fi
  done
  echo "  状态 / 日志目录：$STATE（服务日志：$(log_file)）"
  echo
  echo "${C_B}服务与网络${C_0}"
  if server_alive; then
    echo "  服务：运行中（PID $(server_sig 2>/dev/null || echo '?')）"
  else
    echo "  服务：未运行"
  fi
  echo "  监听：$BIND:$PORT（本机 $(listening && echo 正在监听 || echo 未监听)）"
  echo "  对外端口：${PUBLIC_PORT:-$PORT}（监听端口 $PORT）"
  echo "  客户端地址：$HOSTS"
  echo "  节点名称：$NODE_NAME"
  echo "  uuid：$UUID"
  echo
  echo "${C_B}安全与传输${C_0}"
  if [ "$TRANSPORT" = nudp ]; then
    echo "  传输：NUDP v1（UDP over TCP 承载 + PSK 双向认证 + AES-256-GCM）"
    echo "  预共享密钥指纹（SHA-256 前 128 位）：$(hash_hex "$NUDP_KEY" | cut -c1-32)…"
    echo "  完整密钥：不显示；文件在 $CONF/nudp.key（权限 $(file_mode "$CONF/nudp.key")，$(file_size "$CONF/nudp.key") 字节）"
    echo "  说明：两端必须使用同一个密钥且客户端支持 NUDP；NUDP 仍使用 TCP 端口，不需要放行 UDP。"
    echo "  说明：NUDP 不提供 TLS / 前向保密，密钥泄露等于流量可被解密；对高敏感场景请使用 TCP + TLS。"
  else
    echo "  传输：TCP / TLS 1.3，加密模式：$TLS_MODE"
    if [ -r "$CONF/cert.pem" ] && command -v openssl >/dev/null 2>&1; then
      echo "  证书主体：$(cert_field -subject | sed 's/^subject=//')"
      echo "  证书签发者：$(cert_field -issuer | sed 's/^issuer=//')"
      echo "  证书有效期：$(cert_field -dates | tr '\n' ' ')"
      local cpin lp
      cpin=$(cert_pin_hex 2>/dev/null || true)
      echo "  证书 SHA-256 指纹：${cpin:-取不到}"
      if [ -f "$CONF/links.txt" ]; then
        lp=$(first_link_pin 2>/dev/null || true)
        if [ "$TLS_MODE" = self ] && [ -n "$lp" ]; then
          if [ "$lp" = "$cpin" ]; then echo "  链接里的 pin：与证书一致（${lp}）"; else echo "  链接里的 pin：与当前证书不一致（${lp}），请运行 nakisctl link 重建"; fi
        elif [ "$TLS_MODE" = self ]; then
          echo "  链接里的 pin：无（尚未生成链接，运行 nakisctl link）"
        fi
      fi
      if ! openssl x509 -in "$CONF/cert.pem" -noout -checkend 0 >/dev/null 2>&1; then
        echo "  证书状态：已过期（TCP 客户端会拒绝连接）"
      fi
    elif [ -r "$CONF/cert.pem" ]; then
      echo "  证书：$CONF/cert.pem（未安装 openssl，无法读取详细信息）"
    else
      echo "  证书：缺少 $CONF/cert.pem"
    fi
    if [ "$TLS_MODE" = own ]; then
      echo "  自有证书源文件：证书=${CERT_SRC:-未设置} 私钥=${KEY_SRC:-未设置}"
      echo "  续期后请运行：nakisctl sync-cert"
    fi
    echo "  ECH：$([ "$ECH" = 1 ] && echo "已启用（外层 SNI：$ECH_PUBLIC；配置：$CONF/ech_keys.json）" || echo 未启用)"
    echo "  链接 SNI：${SNI:-（留空，使用地址自身）}"
    echo "  DoH：${DOH:-内置 DoH}"
  fi
  echo
  echo "${C_B}协议与性能参数${C_0}"
  echo "  transport=$TRANSPORT  max_streams=$MAX_STREAMS  window=$WINDOW  max_window=$MAX_WINDOW"
  if [ "$TRANSPORT" != nudp ]; then
    echo "  send_pack=$SEND_PACK  send_tail=$SEND_TAIL  shape_up=${SHAPE_UP:-[]}"
  else
    echo "  NUDP：每方向严格递增 seq + ChaCha20-Poly1305，密钥每 2 分钟按时间派生轮换；握手按时间窗口（容差 1 个 epoch）防重放，随机填充隐藏包长度；接收窗口 / 流复用的 window 等参数同上"
  fi
  echo "  日志级别：$LOG_LEVEL"
  local cc avail
  cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)
  avail=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
  echo "  拥塞控制：${cc:-取不到}（可用：${avail:-取不到}）"
  echo
  echo "${C_B}分享链接${C_0}${C_D}（链接含密钥 / 证书指纹，注意屏幕保密）${C_0}"
  local h out n=0
  while IFS= read -r h; do
    [ -n "$h" ] || continue
    if out=$(link_for_host "$h" 2>&1); then
      echo "  [$h]"
      echo "$out" | sed 's/^/    /'
      n=$((n + 1))
    else
      warn "地址 $h 生成链接失败：$out"
    fi
  done < <(tr ',' '\n' <<<"$HOSTS")
  [ "$n" -gt 0 ] || warn "没有生成任何链接"
  echo "  运行 nakisctl link 可打印订阅文本并刷新 $CONF/links.txt 与 $CONF/sub.txt。"
  echo
}

do_check() {
  is_installed || die "还没有安装，请先运行：nakisctl install"
  load_settings
  local bad=0 notes=0
  echo "${C_B}Nakis 体检${C_0}（$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || true)）"
  if [ -x "$BIN" ]; then
    ok "程序：$BIN（$("$BIN" version 2>/dev/null)）"
  else
    warn "程序缺失或不可执行：$BIN"
    return 1
  fi

  local first_host=${HOSTS%%,*} out=
  if [ -n "$first_host" ] && out=$(link_for_host "$first_host" 2>&1); then
    ok "配置：server.json 校验通过，可以生成链接"
  else
    warn "配置校验失败：${out:-请检查 $CONF/server.json}"
    bad=$((bad + 1))
  fi

  if server_alive; then
    ok "服务：运行中（$(server_sig 2>/dev/null || echo 未知 PID)）"
  else
    warn "服务：没有运行（启动：nakisctl start；日志：nakisctl logs）"
    bad=$((bad + 1))
  fi
  if listening; then
    ok "端口：$BIND:$PORT 正在监听"
  else
    warn "端口：$PORT 没有监听"
    bad=$((bad + 1))
  fi

  if [ "$TRANSPORT" = nudp ]; then
    if validate nudpkey "$NUDP_KEY"; then
      ok "NUDP：密钥格式有效（指纹 $(hash_hex "$NUDP_KEY" | cut -c1-16)…）"
    else
      warn "NUDP：密钥不合法"
      bad=$((bad + 1))
    fi
    if [ -f "$CONF/nudp.key" ]; then
      local kf mode
      kf=$(tr -d '\r\n' <"$CONF/nudp.key" 2>/dev/null || true)
      mode=$(file_mode "$CONF/nudp.key")
      if [ "$kf" = "$NUDP_KEY" ]; then
        ok "密钥文件：与配置一致（$CONF/nudp.key，权限 $mode）"
      else
        warn "密钥文件与当前配置不一致：$CONF/nudp.key（运行 nakisctl config 重写，或手动更新）"
        notes=$((notes + 1))
      fi
      case "$mode" in 600|400) ;; *) warn "密钥文件权限是 $mode，建议 chmod 600 $CONF/nudp.key"; notes=$((notes + 1)) ;; esac
    else
      warn "密钥文件不存在：$CONF/nudp.key"
      notes=$((notes + 1))
    fi
    if timesync_ok; then
      ok "校时：系统时间已同步（NUDP 依赖服务端时钟）"
    else
      warn "校时：没有检测到已同步的校时服务；NUDP 要求服务端时钟误差在约 2 分钟以内"
      echo "  可运行：nakisctl timesync（或手动配置 chrony / systemd-timesyncd）"
      notes=$((notes + 1))
    fi
    echo "  提示：NUDP 是 UDP over TCP；防火墙 / 云安全组只需要放行 TCP ${PUBLIC_PORT:-$PORT}"
  else
    if [ -r "$CONF/cert.pem" ] && [ -r "$CONF/key.pem" ]; then
      ok "TLS：证书和私钥存在且可读（模式：$TLS_MODE）"
    else
      warn "TLS：缺少 $CONF/cert.pem 或 $CONF/key.pem"
      bad=$((bad + 1))
    fi
    if command -v openssl >/dev/null 2>&1 && [ -r "$CONF/cert.pem" ]; then
      local subj dates
      subj=$(cert_field -subject) || true
      dates=$(cert_field -dates) || true
      [ -n "$subj" ] && echo "  证书主体：${subj#subject=}"
      [ -n "$dates" ] && echo "  证书有效期：$(tr '\n' ' ' <<<"$dates")"
      if ! openssl x509 -in "$CONF/cert.pem" -noout -checkend 0 >/dev/null 2>&1; then
        warn "证书已经过期；自签模式运行 nakisctl cert，自有证书续期后运行 nakisctl sync-cert"
        notes=$((notes + 1))
      elif ! openssl x509 -in "$CONF/cert.pem" -noout -checkend 1209600 >/dev/null 2>&1; then
        warn "证书将在 14 天内过期；自有证书续期后运行 nakisctl sync-cert"
        notes=$((notes + 1))
      fi
    fi
    if [ "$TLS_MODE" = self ]; then
      local cpin lp
      cpin=$(cert_pin_hex 2>/dev/null || true)
      lp=$(first_link_pin 2>/dev/null || true)
      if [ -n "$cpin" ] && [ -n "$lp" ] && [ "$cpin" != "$lp" ]; then
        warn "links.txt 里的证书指纹与当前 cert.pem 不一致，请运行 nakisctl link 重建链接"
        notes=$((notes + 1))
      fi
    fi
    if [ "$ECH" = 1 ]; then
      if [ -r "$CONF/ech_keys.json" ]; then
        ok "ECH：已启用，外层 SNI=$ECH_PUBLIC（密钥文件可读）"
      else
        warn "ECH：已启用但缺少 $CONF/ech_keys.json"
        bad=$((bad + 1))
      fi
    fi
  fi

  local ip; ip=$(detect_ip)
  if [ -n "$ip" ]; then
    if [[ "$HOSTS" =~ ^[0-9.,]+$ ]] && [[ ",$HOSTS," != *",$ip,"* ]]; then
      warn "配置里的地址（$HOSTS）和本机公网 IP（$ip）不一致；如果不是 NAT / 转发请运行 nakisctl config 修改"
      notes=$((notes + 1))
    else
      ok "公网 IPv4：$ip"
    fi
  else
    say "公网 IPv4：取不到（可能是纯 IPv6 / 网络受限，不影响服务运行）"
  fi

  if [ "$LAYOUT" = system ]; then
    local fw=0
    if command -v ufw >/dev/null 2>&1; then
      if ufw status 2>/dev/null | grep -q "Status: active"; then
        fw=1
        if ufw status 2>/dev/null | grep -Eq "(^|[[:space:]])$PORT(/tcp)?[[:space:]]+ALLOW"; then
          ok "ufw：已放行 $PORT/tcp"
        else
          warn "ufw 已启用，但没看到放行 $PORT/tcp（可运行 nakisctl firewall）"
          notes=$((notes + 1))
        fi
      else
        say "ufw：未启用"
      fi
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
      fw=1
      if firewall-cmd --query-port="$PORT/tcp" >/dev/null 2>&1 || firewall-cmd --permanent --query-port="$PORT/tcp" >/dev/null 2>&1; then
        ok "firewalld：已放行 $PORT/tcp"
      else
        warn "firewalld 已启用，但没有放行 $PORT/tcp（运行 nakisctl firewall）"
        notes=$((notes + 1))
      fi
    fi
    [ "$fw" = 1 ] || say "本机防火墙：没有检测到已启用的 ufw / firewalld"
  fi
  echo "  云服务器还必须到厂商控制台安全组放行 TCP ${PUBLIC_PORT:-$PORT}（NUDP 也是 TCP）"

  local cc avail
  cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)
  avail=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
  if [ "$cc" = bbr ]; then
    ok "拥塞控制：bbr"
  elif [ -z "$cc" ]; then
    say "拥塞控制：取不到（非 Linux 或 sysctl 不可用）"
  elif [[ " $avail " == *" bbr "* ]]; then
    warn "拥塞控制：$cc（内核支持 bbr，可运行 nakisctl tune 启用）"
    notes=$((notes + 1))
  else
    warn "拥塞控制：$cc（内核未加载 bbr；可运行 modprobe tcp_bbr 或 nakisctl tune）"
    notes=$((notes + 1))
  fi

  local disk mem
  disk=$(df -Pk "$CONF" 2>/dev/null | awk 'NR==2 {print $4}' || true)
  if [[ "$disk" =~ ^[0-9]+$ ]]; then
    if [ "$disk" -lt 131072 ]; then
      warn "磁盘：$CONF 所在分区只剩 $((disk / 1024)) MB（编译更新建议至少 128 MB）"
      notes=$((notes + 1))
    else
      ok "磁盘：$CONF 所在分区剩余 $((disk / 1024)) MB"
    fi
  fi
  mem=$(awk '/MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null || true)
  if [[ "$mem" =~ ^[0-9]+$ ]]; then
    if [ "$mem" -lt 65536 ]; then
      warn "内存：可用仅 $((mem / 1024)) MB"
      notes=$((notes + 1))
    else
      ok "内存：可用 $((mem / 1024)) MB"
    fi
  fi
  if command -v swapon >/dev/null 2>&1; then
    if swapon --show 2>/dev/null | grep -q .; then
      say "Swap：已启用（$(swapon --show --noheadings 2>/dev/null | awk 'NR==1 {print $1" "$3}')）"
    else
      say "Swap：无（内存小可运行 nakisctl tune 创建 2G Swap）"
    fi
  fi

  if [ "$bad" -gt 0 ]; then
    echo
    echo "${C_B}最近日志${C_0}："
    show_log 20
  fi
  echo
  if [ "$bad" -gt 0 ]; then
    warn "体检发现 $bad 项需要处理"
    return 1
  elif [ "$notes" -gt 0 ]; then
    ok "基础检查通过，另有 $notes 项提示（见上）"
  else
    ok "体检全部通过"
  fi
  return 0
}

do_status() {
  is_installed || { echo "未安装"; return 0; }
  load_settings
  local pid=
  pid=$(server_sig 2>/dev/null || true)
  if server_alive; then ok "服务运行中${pid:+（PID $pid）}"; else warn "服务没有运行（运行 nakisctl start，查看日志：nakisctl logs）"; fi
  echo "  程序版本：$("$BIN" version 2>/dev/null)"
  echo "  监听：$BIND:$PORT（本机 $(listening && echo 正在监听 || echo 未监听)）  对外端口：${PUBLIC_PORT:-$PORT}"
  if [ "$TRANSPORT" = nudp ]; then
    echo "  传输：NUDP（PSK 双向认证 + AES-256-GCM；UDP over TCP，防火墙只需 TCP）"
    echo "  密钥指纹：$(hash_hex "$NUDP_KEY" | cut -c1-16)…  密钥文件：$CONF/nudp.key（权限 $(file_mode "$CONF/nudp.key")）"
  else
    echo "  传输：TCP / TLS 1.3  加密模式：$TLS_MODE  ECH：$([ "$ECH" = 1 ] && echo "开（$ECH_PUBLIC）" || echo 关)"
    [ "$TLS_MODE" = self ] && echo "  证书指纹：$(first_link_pin 2>/dev/null || true)"
  fi
  echo "  地址：$HOSTS    节点名：$NODE_NAME    uuid：${UUID:0:8}…"
  echo "  配置目录：$CONF"
  if has_unit; then echo "  日志：journalctl -u $UNIT（或 $CTL logs）"; else echo "  日志：$(log_file)"; fi
  echo "  菜单：$CTL menu    详细配置：$CTL detail    体检：$CTL check"
  echo
  show_log 8
}

do_uninstall() {
  if [ "${1:-}" != -y ] && ! yesno "确定卸载 nakis 服务端并删除全部配置吗？" n; then echo "已取消（无人值守卸载请加 -y）"; return 0; fi
  svc_stop
  if has_unit; then
    systemctl disable "$UNIT" >/dev/null 2>&1
    rm -f "$UNIT_FILE"; systemctl daemon-reload >/dev/null 2>&1
  fi
  rm -f /etc/sysctl.d/99-nakis.conf /etc/sysctl.d/99-nakis-tune.conf 2>/dev/null
  rm -rf "$CONF" "$STATE"
  [ "$LAYOUT" = user ] && [ -n "$BASE" ] && rm -rf "$SRC"
  rm -f "$BIN" "$CTL"
  [ "$LAYOUT" = system ] && id nakis >/dev/null 2>&1 && userdel nakis >/dev/null 2>&1
  [ "$LAYOUT" = user ] && [ -n "$BASE" ] && rmdir "$BIN_DIR" "$BASE" 2>/dev/null
  if [ -d "$GO_ROOT" ]; then
    ok "已卸载（Go 工具链保留在 $GO_ROOT，不需要可手动删除）"
  else
    ok "已卸载"
  fi
}

menu_service() {
  local p
  while :; do
    echo
    echo "${C_B}服务管理${C_0}"
    echo "  1) 启动        2) 停止        3) 重启"
    echo "  4) 状态        5) 查看日志    6) 持续跟随日志"
    echo "  0) 返回"
    read -r -p "请选择: " p </dev/tty || return 0
    case "$p" in
      1) load_settings; svc_start; pause ;;
      2) svc_stop; ok "已停止"; pause ;;
      3) load_settings; svc_start; pause ;;
      4) do_status; pause ;;
      5) show_log 60; pause ;;
      6) follow_log ;;
      0|q|"") return 0 ;;
      *) warn "请输入菜单里的编号" ;;
    esac
  done
}

menu_security() {
  local p
  while :; do
    echo
    echo "${C_B}安全与传输${C_0}"
    echo "  1) 切换传输方式（TCP / NUDP）"
    echo "  2) 轮换 NUDP 预共享密钥"
    echo "  3) 重新生成 uuid（所有旧链接失效）"
    echo "  4) 重新生成自签证书"
    echo "  5) 重新生成 ECH 密钥"
    echo "  6) 同步自有证书（续期后）"
    echo "  0) 返回"
    read -r -p "请选择: " p </dev/tty || return 0
    case "$p" in
      1) do_transport; pause ;;
      2) yesno "轮换后所有旧链接立刻失效，继续吗？" n && do_rotate_key; pause ;;
      3) yesno "重新生成后所有旧链接立刻失效，继续吗？" n && do_uuid; pause ;;
      4) yesno "重新生成后旧链接里的证书指纹失效，继续吗？" n && do_cert; pause ;;
      5) yesno "重新生成后旧链接里的 ECH 配置失效，继续吗？" n && do_ech; pause ;;
      6) do_sync_cert; pause ;;
      0|q|"") return 0 ;;
      *) warn "请输入菜单里的编号" ;;
    esac
  done
}

menu_client() {
  local p link out src
  while :; do
    echo
    echo "${C_B}客户端工具${C_0}"
    echo "  1) 把 nakis:// 链接解析成 client.json"
    echo "  2) 查看订阅节点（默认读本机 sub.txt）"
    echo "  3) 从订阅导出某个节点的 client.json"
    echo "  0) 返回"
    read -r -p "请选择: " p </dev/tty || return 0
    case "$p" in
      1)
        read -r -p "  粘贴 nakis:// 链接: " link </dev/tty || continue
        if [ -n "$link" ]; then
          read -r -p "  保存到哪个文件 [留空=只显示]: " out </dev/tty || continue
          if [ -n "$out" ]; then do_decode "$link" "$out"; else do_decode "$link"; fi
        fi
        pause ;;
      2)
        read -r -p "  订阅文件或 URL [留空=本机 sub.txt]: " src </dev/tty || continue
        if [ -n "$src" ]; then do_nodes "$src"; else do_nodes; fi
        pause ;;
      3)
        read -r -p "  订阅文件或 URL [留空=本机 sub.txt]: " src </dev/tty || continue
        read -r -p "  节点序号（从 1 开始）: " out </dev/tty || continue
        if [ -n "$out" ]; then
          if [ -n "$src" ]; then do_nodes "$src" -n "$out"; else do_nodes -n "$out"; fi
        fi
        pause ;;
      0|q|"") return 0 ;;
      *) warn "请输入菜单里的编号" ;;
    esac
  done
}

menu() {
  have_tty || die "没有可交互的终端，请直接用命令（nakisctl help）"
  local pick
  is_installed && load_settings
  while :; do
    echo
    echo "${C_B}nakis 服务端管理${C_0}${C_D}（$(is_installed && echo "已安装 · 传输 ${TRANSPORT:-?}" || echo 未安装)）${C_0}"
    echo "  1) 分享链接与订阅       2) 详细配置（安全 / 参数 / 文件）"
    echo "  3) 体检                 4) 修改配置"
    echo "  5) 服务管理（启动 / 停止 / 状态 / 日志）"
    echo "  6) 安全与传输（切换 TCP/NUDP、换密钥、换证）"
    echo "  7) 客户端工具（解析链接、订阅节点）"
    echo "  8) 更新到最新版         9) 放行防火墙端口"
    echo " 10) 系统调优（Swap+BBR） 11) 卸载        0) 退出"
    read -r -p "请选择: " pick </dev/tty || exit 0
    case "$pick" in
      1) show_links; pause ;;
      2) do_detail; pause ;;
      3) do_check; pause ;;
      4) do_config; pause ;;
      5) menu_service ;;
      6) menu_security ;;
      7) menu_client ;;
      8) do_update; pause ;;
      9) do_firewall; pause ;;
      10) tune_system; pause ;;
      11) do_uninstall; pause ;;
      0|q|"") exit 0 ;;
      *) warn "请输入菜单里的编号" ;;
    esac
  done
}

usage() {
  sed -n '3,/^$/p' "$SELF" 2>/dev/null | sed '$d' | sed 's/^# \{0,1\}//' || true
}

main() {
  local cmd=${1:-}
  [ $# -gt 0 ] && shift
  case "$cmd" in
    "")        if is_installed; then menu; else do_install; fi ;;
    install)   do_install ;;
    config)    do_config ;;
    link|links|sub) show_links ;;
    detail)    do_detail ;;
    firewall)  do_firewall ;;
    transport) do_transport "${1:-}" ;;
    rotate-key) do_rotate_key ;;
    timesync)  do_timesync ;;
    decode)    do_decode "${1:-}" "${2:-}" ;;
    nodes)     do_nodes "$@" ;;
    start)     is_installed || die "还没有安装"; load_settings; svc_start ;;
    stop)      svc_stop; ok "已停止" ;;
    restart)   is_installed || die "还没有安装"; load_settings; svc_start ;;
    status)    do_status ;;
    logs)      if [ "${1:-}" = -f ]; then follow_log; else show_log 80; fi ;;
    update)    do_update ;;
    uuid)      do_uuid ;;
    cert)      do_cert ;;
    ech)       do_ech ;;
    sync-cert) do_sync_cert ;;
    check)     do_check ;;
    tune)      tune_system ;;
    uninstall) do_uninstall "${1:-}" ;;
    menu)      menu ;;
    help|-h|--help) usage ;;
    *)         usage; exit 2 ;;
  esac
}

# ---------------------------------------------------------------- 运行相关 ----

SVC_USER=
prepare_service_user() {
  SVC_USER=
  [ "$LAYOUT" = system ] || return 0
  if ! id nakis >/dev/null 2>&1; then
    local nologin=/usr/sbin/nologin; [ -x "$nologin" ] || nologin=/sbin/nologin; [ -x "$nologin" ] || nologin=/bin/false
    useradd --system --no-create-home --shell "$nologin" nakis >/dev/null 2>&1 || return 0
  fi
  local f
  if chgrp -R nakis "$CONF" 2>/dev/null && chmod 750 "$CONF"; then
    for f in "$CONF"/server.json "$CONF"/cert.pem "$CONF"/key.pem; do
      [ -f "$f" ] && chmod 640 "$f"
    done
    SVC_USER=nakis
  fi
}

log_file() { printf '%s/server.log' "$STATE"; }
pid_file() { printf '%s/server.pid' "$STATE"; }

proc_is() {
  local pid=$1 want=$2 cmd=
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  if [ -r "/proc/$pid/cmdline" ]; then cmd=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)
  else cmd=$(ps -p "$pid" -o args= 2>/dev/null); fi
  [[ "$cmd" == *"$want"* ]]
}

bg_alive() {
  proc_is "$(cat "$(pid_file)" 2>/dev/null)" "$STATE/server.run"
}

stop_pid() {
  local pid=$1 want=$2 tries=$3 i
  proc_is "$pid" "$want" || return 0
  kill "$pid" 2>/dev/null
  for i in $(seq 1 "$tries"); do proc_is "$pid" "$want" || return 0; sleep 0.5; done
  proc_is "$pid" "$want" && kill -9 "$pid" 2>/dev/null
  return 0
}

bg_stop() {
  local pf cf pid child
  pf=$(pid_file); cf="$STATE/server.child"
  pid=$(cat "$pf" 2>/dev/null); child=$(cat "$cf" 2>/dev/null)
  stop_pid "$pid" "$STATE/server.run" 16
  stop_pid "$child" "$BIN" 4
  rm -f "$pf" "$cf"
}

bg_start() {
  local run log
  run=$STATE/server.run; log=$(log_file)
  mkdir -p "$STATE"
  bg_stop
  if [ -f "$log" ] && [ "$(wc -c <"$log" 2>/dev/null || echo 0)" -gt 5242880 ]; then tail -c 1048576 "$log" >"$log.tmp" && mv "$log.tmp" "$log"; fi
  cat >"$run" <<EOF
#!/usr/bin/env bash
echo \$\$ > "$(pid_file)"
child=
trap 'kill \$child 2>/dev/null; wait \$child 2>/dev/null; exit 0' TERM INT HUP
while :; do
  "$BIN" server -c "$CONF/server.json" >>"$log" 2>&1 &
  child=\$!
  echo \$child > "$STATE/server.child"
  wait \$child
  sleep 2
done
EOF
  chmod 700 "$run"
  if [ "$IS_TERMUX" = 1 ] && command -v termux-wake-lock >/dev/null 2>&1; then termux-wake-lock 2>/dev/null; fi
  if command -v setsid >/dev/null 2>&1; then
    setsid nohup bash "$run" >/dev/null 2>&1 </dev/null &
  else
    nohup bash "$run" >/dev/null 2>&1 </dev/null &
  fi
  disown 2>/dev/null
}

has_unit() { use_systemd && [ -f "$UNIT_FILE" ]; }

svc_stop() {
  if has_unit; then systemctl stop "$UNIT" >/dev/null 2>&1; fi
  bg_stop
}

svc_start() {
  [ -f "$CONF/server.json" ] || die "还没有配置，请先运行：nakisctl install"
  if use_systemd; then
    bg_stop
    prepare_service_user
    {
      echo "[Unit]"
      echo "Description=nakis server"
      echo "After=network-online.target"
      echo "Wants=network-online.target"
      echo
      echo "[Service]"
      [ -n "$SVC_USER" ] && echo "User=$SVC_USER"
      echo "ExecStart=$BIN server -c $CONF/server.json"
      echo "Restart=always"
      echo "RestartSec=2"
      echo "TimeoutStopSec=30"
      echo "LimitNOFILE=1048576"
      echo "NoNewPrivileges=yes"
      echo "AmbientCapabilities=CAP_NET_BIND_SERVICE"
      echo "CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
      echo
      echo "[Install]"
      echo "WantedBy=multi-user.target"
    } | write_file "$UNIT_FILE" 644
    systemctl daemon-reload || die "systemctl daemon-reload 失败"
    systemctl enable "$UNIT" >/dev/null 2>&1
    systemctl restart "$UNIT" || die "启动服务失败，请运行：journalctl -u $UNIT -n 50 --no-pager"
    ok "已作为 systemd 服务运行：$UNIT（开机自启、崩溃自动重启）"
  else
    bg_start
    ok "已在后台运行（带自动重启的守护循环）；日志：$(log_file)"
    if [ "$IS_TERMUX" = 1 ]; then
      warn "Termux 提示：请把 Termux 的电池优化设为「不限制」；开机自启需要安装 Termux:Boot"
    fi
  fi
}

server_alive() {
  if has_unit; then systemctl is-active --quiet "$UNIT"; else bg_alive; fi
}

show_log() {
  local n=${1:-40}
  if has_unit; then journalctl -u "$UNIT" -n "$n" --no-pager 2>/dev/null
  elif [ -f "$(log_file)" ]; then tail -n "$n" "$(log_file)"
  else echo "（还没有日志）"; fi
}

follow_log() {
  if has_unit; then journalctl -u "$UNIT" -f
  elif [ -f "$(log_file)" ]; then tail -n 40 -f "$(log_file)"
  else echo "（还没有日志）"; fi
}

server_sig() {
  if has_unit; then systemctl show -p MainPID --value "$UNIT" 2>/dev/null
  else cat "$STATE/server.child" 2>/dev/null; fi
}

wait_listening() {
  local i s1 s2
  for i in $(seq 1 24); do
    if server_alive && listening; then
      s1=$(server_sig); sleep 1; s2=$(server_sig)
      if [ "$s1" = "$s2" ] && server_alive && listening; then return 0; fi
    else
      sleep 0.5
    fi
  done
  return 1
}

open_firewall() {
  local port=$1 did=
  [ "$LAYOUT" = system ] || return 0
  if command -v ufw >/dev/null 2>&1; then
    if ufw status 2>/dev/null | grep -q "Status: active"; then
      if ufw allow "$port"/tcp >/dev/null 2>&1; then ok "已在 ufw 放行 $port/tcp"; did=1; fi
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if firewall-cmd --permanent --add-port="$port"/tcp >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1; then
      ok "已在 firewalld 放行 $port/tcp"; did=1
    fi
  fi
  if [ -z "$did" ]; then
    say "没有检测到已启用的 ufw / firewalld；如使用云服务器，请在控制台安全组放行 TCP $port"
  fi
}

do_firewall() {
  is_installed || die "还没有安装，请先运行：nakisctl install"
  load_settings
  [ "$LAYOUT" = system ] || { warn "普通用户布局不管理系统防火墙；云服务器请在控制台安全组放行 TCP $PORT"; return 0; }
  open_firewall "$PORT"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw status 2>/dev/null | grep -E "(^|[[:space:]])$PORT(/tcp)?[[:space:]]" || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if firewall-cmd --query-port="$PORT/tcp" >/dev/null 2>&1; then
      ok "firewalld 已放行 $PORT/tcp"
    else
      warn "firewalld 仍未放行 $PORT/tcp，请检查 firewalld 规则"
    fi
  fi
}

restart_and_report() {
  svc_start
  if wait_listening; then
    ok "服务已在端口 $PORT 上监听"
  else
    warn "服务没有在 $PORT 上监听，最近日志："
    show_log 20
    die "启动失败，请根据日志修正后运行 nakisctl config / restart"
  fi
}

validate_settings() {
  local k val
  for k in HOSTS PORT BIND UUID NODE_NAME TRANSPORT ECH LOG_LEVEL MAX_STREAMS WINDOW MAX_WINDOW SEND_PACK SEND_TAIL; do
    val=${!k}
    validate "$(kind_of "$k")" "$val" || die "设置不合法：$k=$val"
  done
  [ "$MAX_WINDOW" -ge "$WINDOW" ] || die "设置不合法：MAX_WINDOW（$MAX_WINDOW）必须 >= WINDOW（$WINDOW）"
  if [ -n "$PUBLIC_PORT" ]; then
    validate port "$PUBLIC_PORT" || die "设置不合法：PUBLIC_PORT=$PUBLIC_PORT"
  fi
  if [ -n "$DOH" ]; then
    validate doh "$DOH" || die "设置不合法：DOH 必须是逗号分隔的 https:// URL"
  fi
  if [ "$ECH" = 1 ]; then
    validate host "$ECH_PUBLIC" || die "设置不合法：ECH_PUBLIC=$ECH_PUBLIC"
  fi
  if [ -n "$SNI" ]; then validate host "$SNI" || die "设置不合法：SNI=$SNI"; fi
  if [ "$TRANSPORT" = tcp ]; then
    validate tls "$TLS_MODE" || die "设置不合法：TLS_MODE=$TLS_MODE"
    validate shape "$SHAPE_UP" || die "设置不合法：SHAPE_UP 格式错误（最多 8 组 [最小,最大]，范围 1..16382，例如 [[120,300]]）"
    [ "$SEND_TAIL" -le $((SEND_PACK - 1)) ] || die "设置不合法：SEND_TAIL 必须 <= SEND_PACK-1"
    if [ "$TLS_MODE" = own ]; then
      validate file "$CERT_SRC" || die "证书文件读不了：${CERT_SRC:-（空）}"
      validate file "$KEY_SRC" || die "私钥文件读不了：${KEY_SRC:-（空）}"
    fi
  else
    if [ -n "$NUDP_KEY" ]; then validate nudpkey "$NUDP_KEY" || die "NUDP 密钥不合法（需要 32 字节标准 base64）"; fi
  fi
}

apply_config() {
  mk_conf_dir
  [ -x "$BIN" ] || die "还没有安装程序，请先运行：nakisctl install"
  validate_settings
  if [ "$TRANSPORT" = nudp ]; then
    if [ -z "$NUDP_KEY" ]; then
      rm -f "$CONF/nudp.key"
      "$BIN" key -out "$CONF/nudp.key" >/dev/null 2>&1 || die "生成 NUDP 密钥失败"
      NUDP_KEY=$(tr -d '\r\n' <"$CONF/nudp.key" 2>/dev/null) || die "读取 NUDP 密钥失败"
      validate nudpkey "$NUDP_KEY" || die "生成的 NUDP 密钥不合法"
      chmod 600 "$CONF/nudp.key" 2>/dev/null || true
    else
      validate nudpkey "$NUDP_KEY" || die "NUDP 密钥不合法（需要 32 字节标准 base64）"
      if ! printf '%s\n' "$NUDP_KEY" | write_file "$CONF/nudp.key" 600; then
        die "写入 NUDP 密钥文件失败：$CONF/nudp.key"
      fi
    fi
    ok "NUDP 密钥已就绪（$CONF/nudp.key，权限 600）"
  else
    # 切到 TCP 后清掉不再使用的 NUDP 密钥，避免把旧 PSK 留在磁盘上。
    NUDP_KEY=; rm -f "$CONF/nudp.key" 2>/dev/null || true
    case "$TLS_MODE" in
      self)
        if [ ! -f "$CONF/cert.pem" ] || [ "${FORCE_CERT:-0}" = 1 ] || [ "$(cat "$CONF/cert.hosts" 2>/dev/null)" != "$HOSTS" ] || [ -f "$CONF/.own" ]; then
          make_cert; echo "$HOSTS" >"$CONF/cert.hosts"; rm -f "$CONF/.own"
        fi ;;
      own) sync_own_cert; touch "$CONF/.own" ;;
    esac
    if [ "$ECH" = 1 ]; then
      if [ ! -f "$CONF/ech_keys.json" ] || [ "${FORCE_ECH:-0}" = 1 ] || [ "$(cat "$CONF/ech.public" 2>/dev/null)" != "$ECH_PUBLIC" ]; then
        make_ech; echo "$ECH_PUBLIC" >"$CONF/ech.public"
      fi
    fi
  fi
  save_settings || die "保存设置失败"
  render_server_json || die "写入 server.json 失败"
  local lerr
  if ! lerr=$(build_links 2>&1); then
    warn "配置文件已写入，但生成链接没通过校验：$lerr"
    warn "请用 nakisctl check 或 nakisctl link 查看详情"
  fi
  if [ "$TRANSPORT" = nudp ]; then
    ensure_timesync || true
  fi
}

wiz_field() {
  local key=$1
  if [ "$ADVANCED" = 1 ] || ! interactive || env_set "$key"; then
    shift
    prompt "$key" "$@"
  fi
}

wiz_choose() {
  local key=$1
  if [ "$ADVANCED" = 1 ] || ! interactive || env_set "$key"; then
    shift
    choose "$key" "$@"
  fi
}

wizard() {
  local first=${1:-0} ip
  echo
  echo "${C_B}—— 基础设置 ——${C_0}"
  echo "${C_D}直接回车 = 使用方括号里的当前值；可选项输入 - 清空${C_0}"
  if [ -z "$HOSTS" ] && [ -z "${NAKIS_HOSTS:-}${NAKIS_HOST:-}" ]; then
    ip=$(detect_ip); HOSTS=${ip:-}
  fi
  if [ -n "${NAKIS_HOST:-}" ] && [ -z "${NAKIS_HOSTS:-}" ]; then NAKIS_HOSTS=$NAKIS_HOST; fi
  prompt HOSTS "客户端连接用的地址（公网 IP 或域名，多个用逗号隔开，每个出一条链接）"
  [ -n "$HOSTS" ] || die "必须提供服务器地址（NAKIS_HOSTS=ip 或域名）"
  prompt PORT "监听端口"
  prompt NODE_NAME "节点名称（客户端里显示）"
  if [ -z "$UUID" ]; then UUID=$(new_uuid); fi
  if env_set UUID || [ "$ADVANCED" = 1 ] || ! interactive; then
    prompt UUID "uuid（回车保持不变；想换就粘贴你自己的）"
  fi

  choose TRANSPORT "传输方式：" \
    "tcp 标准 TCP + TLS（默认，兼容已有客户端）" \
    "nudp UDP over TCP（PSK 双向认证，无需证书；仍是 TCP 端口）"
  if [ "$TRANSPORT" = nudp ]; then
    if [ -z "$NUDP_KEY" ]; then
      say "NUDP 密钥会自动生成；客户端只需导入链接（链接里已带密钥）。"
    else
      say "将保留当前 NUDP 密钥；要换密钥可进入高级设置，或之后运行 nakisctl rotate-key。"
    fi
  fi

  if interactive && [ "$ADVANCED" != 1 ]; then
    echo
    if yesno "要查看/修改高级参数吗（监听地址、外部端口、DoH、窗口、TLS/ECH/SNI、合包/整形）？" n; then ADVANCED=1; fi
  fi
  if [ "$ADVANCED" = 1 ]; then
    echo
    echo "${C_B}—— 高级参数 ——${C_0}${C_D}（直接回车保留当前值）${C_0}"
  fi

  if [ "$TRANSPORT" = nudp ]; then
    wiz_field NUDP_KEY "NUDP 预共享密钥（留空自动生成或沿用；输入 - 重新生成）" opt
    if [ -z "$NUDP_KEY" ] && [ "$ADVANCED" = 1 ]; then
      say "将自动生成新的 NUDP 密钥"
    fi
  else
    wiz_choose TLS_MODE "传输加密方式：" \
      "self 自签证书（推荐，链接里自带证书指纹，无需域名）" \
      "own 使用你自己的证书（域名 + 受信任证书，如 Let's Encrypt）"
    if [ "$TLS_MODE" = own ]; then
      echo "  ${C_D}自有证书需要填写文件路径（续期后运行 nakisctl sync-cert）${C_0}"
      prompt CERT_SRC "证书文件路径（fullchain.pem）"
      prompt KEY_SRC "私钥文件路径"
    fi
    wiz_field ECH "是否启用 ECH（0 = 不启用，1 = 启用；把真实 SNI 加密，外层只显示一个公共名字）"
    if [ "$ECH" = 1 ] && { [ "$ADVANCED" = 1 ] || ! interactive || env_set ECH_PUBLIC || env_set ECH; }; then
      prompt ECH_PUBLIC "ECH 外层 SNI（旁观者看到的名字）"
    fi
    wiz_field SNI "链接里的 sni（留空 = 域名地址用它自己，IP 地址不设）" opt
  fi
  wiz_field PUBLIC_PORT "对外端口（和监听端口不同才填，比如做了端口转发；留空 = 同监听端口）" opt
  wiz_field BIND "监听地址（0.0.0.0 = 所有 IPv4；:: = 所有地址）"
  wiz_field DOH "解析目标域名用的 DoH 服务器（逗号分隔 https:// URL，留空 = 内置 DoH）" opt
  wiz_field LOG_LEVEL "日志级别（debug / info / warn / error）"
  wiz_field MAX_STREAMS "每条 carrier 最大并发流数（1-8192）"
  wiz_field WINDOW "单流初始窗口字节数（16384-268435456）"
  wiz_field MAX_WINDOW "单流最大窗口字节数（必须 >= window，<=268435456）"
  if [ "$TRANSPORT" != nudp ]; then
    wiz_field SEND_PACK "聚包批次上限字节数（1024-65535）"
    wiz_field SEND_TAIL "尾包合并阈值（0..send_pack-1）"
    wiz_field SHAPE_UP "前 8 包长度范围 JSON（如 [[120,300],[600,1200]]；留空 = []）" opt
  fi

  if [ "$MAX_WINDOW" -lt "$WINDOW" ]; then
    if [ "$ADVANCED" = 1 ] && interactive && ! env_set MAX_WINDOW && ! env_set WINDOW; then
      warn "MAX_WINDOW 不能小于 WINDOW"
      prompt MAX_WINDOW "重新填写最大窗口字节数（必须 >= $WINDOW）"
    fi
    [ "$MAX_WINDOW" -ge "$WINDOW" ] || die "设置不合法：MAX_WINDOW 必须 >= WINDOW"
  fi
  if [ "$TRANSPORT" != nudp ] && [ "$SEND_TAIL" -gt $((SEND_PACK - 1)) ]; then
    if [ "$ADVANCED" = 1 ] && interactive && ! env_set SEND_TAIL && ! env_set SEND_PACK; then
      warn "SEND_TAIL 不能大于 SEND_PACK-1"
      prompt SEND_TAIL "重新填写尾包阈值（0..$((SEND_PACK - 1))）"
    fi
    [ "$SEND_TAIL" -le $((SEND_PACK - 1)) ] || die "设置不合法：SEND_TAIL 必须 <= SEND_PACK-1"
  fi
}

main "$@"
