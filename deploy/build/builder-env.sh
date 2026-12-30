#!/bin/sh
# 容器启动和下游 Dockerfile 的 RUN 指令共用此入口。代理只在进程环境中传递。
set -eu

fail() {
    # 地址可能包含代理凭据，错误信息只报告配置类型。
    printf '%s\n' "$1" >&2
    exit 2
}

check_endpoint() {
    # 允许主机名、IPv4 或带方括号的 IPv6，拒绝空主机和无效端口。
    case "$1" in
        *[[:space:][:cntrl:]]*) fail '网络地址包含无效字符' ;;
    esac
    authority=${1#*://}
    authority=${authority%%/*}
    authority=${authority##*@}
    printf '%s\n' "$authority" | grep -Eq '^([[:alnum:]_.-]+|\[[[:xdigit:]:.]+\])(:[0-9]{1,5})?$' ||
        fail '网络地址缺少有效的主机或端口'
    case "$authority" in
        *']') ;;
        *:*)
            port=${authority##*:}
            [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || fail '网络端口超出范围' ;;
    esac
}

proxy_url() {
    case "$1" in
        '') return 0 ;;
        socks://*) set -- "socks5h://${1#socks://}" ;;
        http://*|https://*|socks4://*|socks4a://*|socks5://*|socks5h://*) ;;
        *) fail '不支持的代理协议' ;;
    esac
    check_endpoint "$1"
    printf '%s' "$1"
}

configure_proxies() {
    all_proxy=$(proxy_url "${all_proxy:-${ALL_PROXY:-}}")
    http_proxy=$(proxy_url "${http_proxy:-${HTTP_PROXY:-$all_proxy}}")
    https_proxy=$(proxy_url "${https_proxy:-${HTTPS_PROXY:-${all_proxy:-$http_proxy}}}")
    http_proxy=${http_proxy:-$https_proxy}
    no_proxy=${no_proxy:-${NO_PROXY:-}}
    export http_proxy https_proxy all_proxy no_proxy
    export HTTP_PROXY="$http_proxy" HTTPS_PROXY="$https_proxy" ALL_PROXY="$all_proxy" NO_PROXY="$no_proxy"
}

check_registry() {
    case "$1" in
        http://*|https://*) check_endpoint "$1" ;;
        *) fail '请指定 HTTP(S) 包源' ;;
    esac
}

configure_node() {
    npm_config_registry=${TUNNEL_NPM_REGISTRY:-${npm_config_registry:-${NPM_CONFIG_REGISTRY:-https://registry.npmmirror.com/}}}
    pnpm_config_registry=${TUNNEL_NPM_REGISTRY:-${pnpm_config_registry:-${PNPM_CONFIG_REGISTRY:-$npm_config_registry}}}
    check_registry "$npm_config_registry"
    check_registry "$pnpm_config_registry"
    export npm_config_registry pnpm_config_registry
    export NPM_CONFIG_REGISTRY="$npm_config_registry" PNPM_CONFIG_REGISTRY="$pnpm_config_registry"

    npm_config_proxy=$(proxy_url "${npm_config_proxy:-${NPM_CONFIG_PROXY:-$http_proxy}}")
    npm_config_https_proxy=$(proxy_url "${npm_config_https_proxy:-${NPM_CONFIG_HTTPS_PROXY:-$https_proxy}}")
    pnpm_config_http_proxy=$(proxy_url "${pnpm_config_http_proxy:-${PNPM_CONFIG_HTTP_PROXY:-$http_proxy}}")
    pnpm_config_https_proxy=$(proxy_url "${pnpm_config_https_proxy:-${PNPM_CONFIG_HTTPS_PROXY:-$https_proxy}}")
    if [ -n "$npm_config_proxy" ]; then export npm_config_proxy NPM_CONFIG_PROXY="$npm_config_proxy"; fi
    if [ -n "$npm_config_https_proxy" ]; then export npm_config_https_proxy NPM_CONFIG_HTTPS_PROXY="$npm_config_https_proxy"; fi
    if [ -n "$pnpm_config_http_proxy" ]; then export pnpm_config_http_proxy PNPM_CONFIG_HTTP_PROXY="$pnpm_config_http_proxy"; fi
    if [ -n "$pnpm_config_https_proxy" ]; then export pnpm_config_https_proxy PNPM_CONFIG_HTTPS_PROXY="$pnpm_config_https_proxy"; fi
    export NPM_CONFIG_NOPROXY="${NPM_CONFIG_NOPROXY:-$no_proxy}" PNPM_CONFIG_NO_PROXY="${PNPM_CONFIG_NO_PROXY:-$no_proxy}"
}

configure_cargo() {
    CARGO_HTTP_PROXY=$(proxy_url "${CARGO_HTTP_PROXY:-$https_proxy}")
    if [ -n "$CARGO_HTTP_PROXY" ]; then export CARGO_HTTP_PROXY; fi
    export RUSTUP_DIST_SERVER="${RUSTUP_DIST_SERVER:-https://rsproxy.cn}"
    export RUSTUP_UPDATE_ROOT="${RUSTUP_UPDATE_ROOT:-https://rsproxy.cn/rustup}"
    for endpoint in "$RUSTUP_DIST_SERVER" "$RUSTUP_UPDATE_ROOT"; do
        case "$endpoint" in
            file:///*) ;; # 交叉工具链构建可以挂载离线发行目录。
            *) check_registry "$endpoint" ;;
        esac
    done

    index=${TUNNEL_CARGO_INDEX:-sparse+https://rsproxy.cn/index/}
    if [ "$index" != crates-io ]; then
        index=${index#sparse+}
        check_registry "$index"
        case "$index" in
            *[!a-zA-Z0-9+./:_~\[\]-]*) fail '索引地址含不允许的字符' ;;
        esac
        index="sparse+${index%/}/"
    fi
    # Cargo 无法通过注册表环境变量替换 crates.io 的下载源，必须使用 source 配置。
    config=''
    case "$index" in
        crates-io|sparse+https://index.crates.io/) ;;
        *)
            source=tunnel
            if [ "$index" = sparse+https://rsproxy.cn/index/ ]; then source=rsproxy; fi
            config=$(printf '[source.crates-io]\nreplace-with = "%s"\n[source.%s]\nregistry = "%s"\n' \
                "$source" "$source" "$index") ;;
    esac
    home=${CARGO_HOME:-/usr/local/cargo}
    case "$home" in /*) ;; *) home="$PWD/$home" ;; esac
    if [ ! -f "$home/config" ] && [ -f "$home/config.toml" ] && [ "$(cat "$home/config.toml")" = "$config" ]; then
        return 0
    fi
    # 自定义源单独生成进程配置，保留挂载的缓存和互斥锁，不改写宿主配置。
    mkdir -p "$home/registry" "$home/git"
    cfg=$(mktemp -d)
    for item in registry git bin credentials.toml .package-cache .package-cache-mutate; do
        ln -s "$home/$item" "$cfg/$item"
    done
    printf '%s\n' "$config" > "$cfg/config.toml"
    export CARGO_HOME="$cfg"
}

configure_proxies
if [ -x /usr/local/cargo/bin/rustup ]; then
    configure_cargo
else
    configure_node
fi

case "${0##*/}" in
    cargo|rustup) exec "/usr/local/cargo/bin/${0##*/}" "$@" ;;
    npm|pnpm|npx) exec "/usr/local/bin/${0##*/}" "$@" ;;
esac
if [ -x /usr/local/bin/docker-entrypoint.sh ]; then
    exec /usr/local/bin/docker-entrypoint.sh "$@"
fi
exec "$@"
