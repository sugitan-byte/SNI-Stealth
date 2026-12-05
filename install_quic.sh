#!/usr/bin/env bash
# ==============================================================================
# Phantom-QUIC (HTTP/3 QUIC v1 Traffic Morphing) — VPS One-Click Installer
# Features:
#   - Self-contained Go source bundle (zero external Go module dependencies)
#   - Chrome-on-Windows-10 JA3 TLS 1.3 PSK Handshake inside QUIC v1 Initial
#   - ChaCha20-Poly1305 & AES-256-GCM AEAD inside Fake JSON-RPC 2.0 envelopes
#   - Adaptive Padding (400..1280B) + Jittered Heartbeat (10s +/- 3s)
#   - Interactive Custom Host / UDP Port / SNI / Cipher / Token Menu (`kk-quic`)
#   - One-Click Admin Import String (`kkquic://...`)
# ==============================================================================
set -euo pipefail

APP_DIR="/opt/phantom-quic"
CONF_DIR="/etc/phantom-quic"
CONF_FILE="${CONF_DIR}/server.properties"
SVC_NAME="kk-phantom-quic"
SVC_FILE="/etc/systemd/system/${SVC_NAME}.service"
CLI_BIN="/usr/local/bin/kk-quic"
GO_VER="1.24.3"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Please run as root (sudo bash install_quic.sh)${NC}"
  exit 1
fi

HOST_ARG=""
PORT_ARG=""
SNI_ARG=""
CIPHER_ARG=""
TOKEN_ARG=""
HB_ARG=""
NON_INTERACTIVE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST_ARG="$2"; shift 2 ;;
    --port) PORT_ARG="$2"; shift 2 ;;
    --sni) SNI_ARG="$2"; shift 2 ;;
    --cipher) CIPHER_ARG="$2"; shift 2 ;;
    --token) TOKEN_ARG="$2"; shift 2 ;;
    --heartbeat) HB_ARG="$2"; shift 2 ;;
    --non-interactive|-y) NON_INTERACTIVE=1; shift ;;
    *) shift ;;
  esac
done

detect_ip() {
  local ip=""
  for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com"; do
    ip="$(curl -4 -fsSL --max-time 4 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "$ip"
      return
    fi
  done
  hostname -I 2>/dev/null | awk '{print $1}'
}

ensure_go() {
  export PATH="/usr/local/go/bin:$PATH"
  if command -v go >/dev/null 2>&1; then
    local v
    v="$(go version | awk '{print $3}' | sed 's/^go//')"
    local maj min
    maj="$(echo "$v" | cut -d. -f1)"
    min="$(echo "$v" | cut -d. -f2)"
    if [[ "$maj" -gt 1 ]] || { [[ "$maj" -eq 1 ]] && [[ "$min" -ge 22 ]]; }; then
      echo -e "${GREEN}[OK] Using Go ${v}${NC}"
      return
    fi
  fi
  echo -e "${CYAN}[*] Installing Go ${GO_VER}...${NC}"
  local arch="amd64"
  case "$(uname -m)" in
    aarch64|arm64) arch="arm64" ;;
    x86_64|amd64) arch="amd64" ;;
    armv7l|armv6l) arch="armv6l" ;;
  esac
  local tarball="go${GO_VER}.linux-${arch}.tar.gz"
  curl -fsSL "https://go.dev/dl/${tarball}" -o "/tmp/${tarball}"
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "/tmp/${tarball}"
  rm -f "/tmp/${tarball}"
  export PATH="/usr/local/go/bin:$PATH"
  echo -e "${GREEN}[OK] Installed $(go version)${NC}"
}

extract_and_build() {
  echo -e "${CYAN}[*] Extracting & compiling Phantom-QUIC Go engine...${NC}"
  mkdir -p "${APP_DIR}/src" "${CONF_DIR}"
  base64 -d <<'__PHANTOM_QUIC_ARCHIVE__' | tar -xz -C "${APP_DIR}/src"
H4sIAJ9KFGsC/+29+14bSbIwOP/CU2Szv/aUQMi6IbDa+Ldc7Lanbcxn6JlzlmWYQipJNUhValUJ
8HGzr7PvsU+2cctLXSTk7j7T/Z1BM22hzMhbZGRkZERkZO157fn/eerfvw38fjD703/Lp86fRd/1
eqtt/8b0Rr3ZaP5J3f/pX/CZJ6k/g+b/9O/5ae6pSRpOgv3G7otO+0Wj/eJFbafV3tndba//6enz
P/4zjGuTuP/f2wYu6k67vWT97+TXf6fT+JOq/yvX/yyO02Vwj+X/b/qByZ+PAzUd+VEaT7Z/moe9
9fVhrBq15hMD+Df41J72/6f939n/d9t7td29nXaz2Xpa/v8Gn96k/zwJZrfBTL5qw/hfu/83djv1
/PpvtXdbT/v/v+Iz9Xs3/jBQEz+M1tfDyTSepcpbX9u4ng/CeAP+CKJe3A+j4fNRcI+/B2N/SN+T
FL/GMf2KAvoVJ/zv8yQcRv4YfyTprBdHt/InVEQgyeeox99Jzx8TILKhjXX4wxVGnodRGsygqufT
WZxChyrr6+nnaaCYWo/iaBAOFVQ876Xqy/ra+zBJg0jxh9tbXzuPb0yaSYQdb5ZeB356FvQUtLK+
9ilO/TTAn/ChlOPQH59Dt+J5qhT2r3Y8n/lpGEfrax/8+7MgSeDvRKD/Gsyu4yTgZq7jeLz+IJ3t
jcMgSk+DYOZ0td8L+wh5sXd5/TkN1tcSrk5t0lBrH+a6gfU1v9+ffZhD5wFttU9/+zBPg3tOxRo2
Afu1H49PD+A3tjmYRz3lTdWmbbeihkGK+V4lA44dmda4+tqn93HvxqtA14IBdNWm/xiNJWcWpPNZ
JFkL20qkLT/TViXTmG6LE9S+8p1M06DGINLCGU25g8HeYChz6hADJMcRz7ZuHDIi7Pp07H/GZMbv
J/p95PdGgPvJXJNHBsOJnuGJP72Qibp0hgoQaTw9GkHBHlCt9O3Lg8HMOPb7p7N4GszSMEi8qZ+O
hAKrCru/6XadEDSoqmA2U919FSe1j9MgokKAqHBAGd/sqygcI6RMxvrag56xQe1oDBSIaE16WAWt
4tpJcHfW86MomHkDyBrEgMReDZM8anJtHEYBgssCrZ3PwskZsIbAA7jz4D71KlAOe0CQ+/tqY0P9
/LOBf+snp7NgEN57mF9VG//HRgXzv9EAML4UOEyi8/c3uGGcqzSM5jADOIq1m1u3G2fTcZie2DJV
1cRu3JR39eb2on6J+bcL8xuUn9yFaW+kbqgHPR9W7MaY2MZGF7sEo7xFLMMQqYtIZjXhK/vqFpMe
TEHkl4Viz56VjNzWAmPp6vFnK4d0tSVNqGAMDRQ6M4qTtKquDJEgiROe3kLGKfTGaahCJYRu9i3d
5JvFOv4Sh5Gpghu55fIP2RGnyExhKjaSoAcEeHUTfF6CN2a9BbSNNPO9glpM8ciMSjaN2kEah95t
5Tt3BIDdSL3aVztOMxlmDmDZ1mbE2H9FU62605bdJgoNTfz7K80yflFTym3I3WGcph5wwWv+EgV3
/8uwRpx6lWUo3qblnNSPmNnwvD9Flpwho09BEo9vA+HW3gbAbBCXsuS0iAfhT6qLmBEy4EzNXB4q
1pVK8yvXeAUIwFprZ0H6CY6qh/MB8DuvrV6+VM16JQvwt1mYBgUIqfaZxQct/8Gwy4wf/qquE0OK
OIVGQf3BfQLTeN8AbupsHV6zUd8k0QAoIo76VdXZ2Wl1KlhSk0IXto+bwFuwhwBX2xF42kuwJYLP
7CgI8FBFrNhdN1HO7FbUbC78fBirpDYL/On7OJ7iZgDbAE4F1XpBHaiqdv1FRzYDRARM2CyYxGmQ
IYukRkhFlL+ZxROcQahL9oLcvMFwxwFvzLIeXm4nNRkTEbXer9Zwu/Ln45STnT1AEzitG4UzV7pN
TG9S7J0/he2xLyPyoB+VKu54F93oslarSS89AIaNQT1T9fu9egV7LJUSmgDH/XHwPo6GrAJBcBcV
WIvwYh6klDgbAaNcUsRdpPmJKmtT6Xmx9RSFp/HIzAzT4qk/S4L/9eO7o2xlpesKUvpAop9t6cN5
OO5jaZBckVBPgmGchiTfHiMkVfWdGoMMQiUrlkHBBoRLTuiDVtx5jORBgCXYcIWV3uhdNIjLhnJE
q+JtMB7H3nhUO5p9nqbxsZ/6f+wRgbg1OoTZS6oKtsMkNzLoSzj47AztIOpTR5keeLTIehgtyAhq
Zu/En4CJ46N3x/LnmfyJSxzZkC3g7oI21exXkLQIjQypDzCEDzjY1U5BhkkH3sYFDOQ6uAQc/BNW
eNBX3yYqicL9b3/Cuva/vd3Icg8eSe3s5B2homIX9R9lvqZ4FoNuPLN8GGvFM1lXOfjG80jXHRsR
MDJ2OwjYEOxZDSeSaAC+gXUH+I1MwOvLCq/wLmwGcZdlte5Aqgq7WTMnN5LHZB+7o60RtgRdf5Lq
g81ZCrx/IgKmJCGlnX08+uFsh3M9FPB41p1DbkVqrDCCavpECr2Dv5DMaxN7csPjAExMosGSCspK
XKkru2A/cJsJYUDxuI+DnfnREM7wpiT3FSqEfJ1Ye5fQaabvaVm5DxsMMHpbrAp1VjJyEdYxnQW3
0BIfEwzshczq5XeYhRUinGnMHJxweouFAAVTPu8hBszxdH3t+XMFctMUdn4Fx4qRQmJWtw31Fnh8
MoINV6GKJUhhE7jzpwore44rGKqbqU9vjtSLep3Fk2TqMsPeTZ6tU4ZJ1NVXlWYJhmyVYUYDH/Yt
nqmr/J7uEBq2nVkw3+VZBOLDoiizkqDif/otOAGOcEGaERzFkymcof9y0PKEG3zy70yvoZIMfxF8
X6ogSf1rOI2NgMkgwveB0+Ci3NccJ1G9cDriDGgXvjZYSLPcZxTc116j1gqGd0bHME9Qc9G9rGS5
Ey7V2hHVeOJPAjOWyiObd277X2n3lvWCLA1Em1Yzf4a/9Wc0VqsR6sXTzx4mQceBGYAg0+i+uKzo
hWj0NZqbOYSLpS41nNXf4PJAYDl1wBndXej5JefOs+wb3f1sibeEDtyihzNgK8yvc+dNWCMH83QE
fDbs+bh9nBycA6auwwgViyqZT/EYjTvg3DZguB5vHJhlO/0N/Ky9O629/mnujz2LdEgjxQNm40kW
adjJpSRmizwGbuIrRDcrVWM9MJ4bxjydAGAjOKcUr7GjNpVzKjA6NS4BLJoFcy19O6JzmeRsBGfJ
lFqOuiyROjzZclpNE+WsVhPCYma7hNtalUCOHT6CvB4zEFLd0Z96kHKAE85kdVjuyFYaV2ZIll8t
GspDnp/rnqM6XDo6GJ6i0g5aRM13TRjKRo8O2KgHwf8IJI3l8F2bGo3fBnI61rPkaxCdE2qD2u0W
fgOzUAKMcgcKGV5QG9YUAlSwKlK+FGoyKhnqyizYBh47g2Xm20WHuzgX9gCPp28PTs4/frjC3eTq
/OMPr0+en70++vT6/OqH1/+pguiWGjNKGtPguyj1rO4GWmNef8ynuYz4qTbMT3WNVEuK/Ft/DDjC
FUGYYcVMtnpOy9dthVi18cFPbpBvAO9WBI2DK6u+76jvdRtage9tYO52ytnQXGMne4zf+DhPr+M5
7OvnR6cKgZUGhqonjnyT6T5kbBsVEBzt6+096vJ9OJlPUKcArGkGk6Jwsg0g1Hgrwreu7TCOx96G
pG7IXg5VvY+HVg7HSkg2pyqoHJ2jSDRBbRBuCo5CCNcIK2NE66E2meBwD6Xzhk5Xm6k+frjz2lWb
Zv4xz8wLldvkycMMR6qErE1nKjDXEQ8x18Em5so5RLqyKTioavluU69Jq2zMqdk1RBXk+8GQFzps
Qq/vp+OwF6bq6P07QnKiYqh8FvYDNQjHgRK1RKLuYN0gYm8hqy+I/WuYhKlHsjb0gZLewD/ML0Wn
PKihFLFAsZzRuQrec2pVA6f1pjwLRb2phcypPu305NSftoSrwJQZE87NAoLTvkEw7v7RrVglvgdm
Gt16G0U2soGbf5RRA7ujgax1V7VdrNKyodWq0jRRVPcb4IozDBQ634CsAitrgF9dtb29jC2q58r2
qKLCBJYe7GjAXDcqcvCf3TqqzpwytvS4bfowMJ0Qpo+r+VtYEHSedu0FfIbG5lyp+VTspHTk8N6e
n58+b5nzx/nMHwzCnvoQz6YjQE1F+IC0hfwTuOa8P+0+fw6itGfIZv/bPmyPTBb4d4Xkaxgmb86w
HftjFsz0/lPhzmbZf4bQkDdNUttxF89nrz/99fWnq0+vD47/UzoHQv3/jfvZ0kZJCg6HRyOj2SR9
KdDSGdme2VjEdujaSZyGg88ewUO9bHSunb37/t3Jeeb3+etPHyqkQaWFzosbpDEsuO4oRcawgSSj
eZoiIvvxXaQysyFyQK22UdHIM+dL4s2YRPpaEDme/L+e/L/+KP5fe41G7UWn9eJFvfnk//Vv4v/F
KlD5+h38v3baRf+vRufJ/+v39f9CDWKZ/xdpr5Nf6An2m7l/MbEW3L9Y9Dpgvyjt6cVSVC6x1Cfs
7OSdUvlE1g5+vfeY67rExp+i65I7DONLlPUksr5J5JrkOCYp68vk+oqBTIcOTwXvJ7//uVB5zo2A
u0luBG7PKqzGkUF8ydrSOTVjSxdTujFnl1uzdZe6i6zdVo/UcztQIcs8nH8/Rj3UJnkFHFQzY68a
hyvr/jDzV3R+IGOGpapHHRboH9TDoLz7GtsDeXfGdWsJnET8u5LaraBfdKHA87TjQEHt0Ch+WZdI
nwFVrdSZX+99YZXbMBvLVNzsmedH/XhCNgxvD61eBJQ8BqStHgnpILI2WDI0Ho1m8ST4Wxg16q6h
WUaO5oCeY3iVH7z8q07nSzFuUJC3kuQmwXi0rGA2ofFga1GYwnydstfDihaid1xI0KEtQ/Q3m4sM
vtBMiVO0xEsEZw9NJcbEyAvtB0haZ9Wsn6bBZEodrH9nfr1UbfNja0trEqwtylqiPDvIovmpDLtL
0Euq6TzRHsN/6Enosao+voOzJNC519yp17Wy/kM4hhMoa+wr7BTjdhSrWeL/gj4rgTY8QmbNw4VL
K65CRkf08QpqogYziva8+8svGexKjiHiGrOg9zkXG4D4hmQAsbFYC5pLRWhQI3tMDvQsC6ptb+U+
n8ZjIusw4XhHHEQwfbPwNvBkbWd8Q/RKzSkgankVRNmoV8a1yzxHxraLGnY18MNx0Bc26rg7XMMG
d6MVVLR69n8RvwBxC01LbruiiVZ3fkgaCFyBpHhwkKY1VMsXAlLjF1T8rejTwGroVZ0anPXdX+S9
gEMllwPJw45U2fvOssiM31tOHEDZFX1srV3uGphjPCBuVr66l1neeqWWN8djDZG6VtpLPepaRkIp
p7ysf40j815q+cYS1q3yoCOzzyBXwoZdYbKoKhlmZYHzXW+B850xIgJODgYpcgapqGt4kMbg5r5q
Cm/TSa/UnmspES6mc/fVXtb0aarMLPt1t8SiOVrrZUybPTLfaWcU/K1FXSa0BbOpxczsJIoF0mTr
RdvL+XesME9BXyS7VZ0V1oqyVonPAvlc4A7rui5YUcVml7ovrC3WuB59PDl5fXT++th0lvtmO4va
V+znir0y9F/WJ0Iiecn4fTWGJarmQAdjbftio3CiYDmSRSwmZxnmenJGOI75dkLJMWF9LaeqFTM7
T64uTAtkiXTDRvNvqPcFO/jKckTO4s+WcnKrXSBC0Kqa5flCTo6YrS5IZEUJWXUF350MKxAY8rZF
P/emrupKllnev+MRl9ucewDruh/jsfkOlu3JL7f1ZJb5Q+i8Vasj/pNlLmj3Ev7CIxdWqnkObkBr
WZ5jkvTZehGJFvlKzpKQ4yt6aYzpGsYsED4Dy08sCouPxsMg1Zu2lhEy99bKj8v2YNwX6rY+LYbA
U+MjqPfOLAYT3vo0cx7xT8FNCQbQaqcpn27MFNaeFgiqgmp24pyYvv2IjMTTXZY6EeCl8fHOXSYw
olQ6B5RaJhTFqaKebuj5Wkku4HoZn7A8BZ88CKcgFSnuutDTSvcrOum4H+T8bHJEoP3Le/4YSdUb
41+kRcCfMs/IJinDrgvAXtrTjIfzPNKknB+RJqViXCdxTaU9ZIkn8XEw9j97fIjUzrGOKORQZKNe
8IpaeqktIVdV67iICxtvxIkL62p34rgSO0jRB8zC/jCw2KkKXGUhUvl2hRFzx2U3XGDKelZtZPWO
y3Q07sFC7MA8X+yum1fQ2EodBY3MpmVxZMGEBZeRjHPm4xzTyTSaMRKDZLD9yjEVs2hTteICm4ih
+aJduCDoFJQtLCkssxDnTMOOsGWlK+6TyC1f0xOt3jH9EuRlzL966Qvlj113YcKr4Yiu2g670esF
09Rb/cJMmcyuN5pHL83QnOcXP3Zp6ZaRpPrYpEVi45TXy7l7y27ojIFTMt7TBKd3ybyGTGdkSvQe
8cETvWne7Y2Tjd9b0f6u8B5jl00aIFxWVnLGazR3a3X4X6PbqO/V9zbI5cpZGugNlnXS+5c75gGx
F5ERhXmfOVpkG2fTOB5Am2jbCKMEfZ1YD6pIEarO35+pRq2lHI0otsFLq+j2SMmmJV49RyMf/t+s
Q2sHsFZlWXbR1tDDdBTu/SAZ9ib/I9wKc252Ke+X2lMLN1FI+S1cp6ieX+s0lalksbuUXER/zFmq
sLAKLlHl1UMv/jv9sNZ65Hfn3vuO38d3IGSVjJTJsyIsjQp+s58h6IPXZ98ffWAGR/n7pfTOQkoU
/hXoo/TK+SZkcjMCZTGgEwpLlpV2bH5znMq0ac4xy2E1dkPrGutk2bRWjePnElhma5WiLyhMDSZC
77qOfZRGgOlHst7lIi1pIn6h3+jD7+LWJa4PiXjl855uLzxINkmA363gzkf+e1o4e/hD+9E8+X89
+X/l43924N9Oa+fJ/+vf4JP1r3neI6Pab+wDttz/C3298uu/3W48xf/6l/p/0fRnHMCYFJ777AUm
v0T8twlBrz9yfo4mfs/5OYOzqPMTTj/NnY6bML9Ox0HGy+w6jPzZ55yjGTuYTfx0BPlpxoOM3cZg
vwbxPKGeZ2U0jKqjzyEbOlPkO4WZcjBZ13nvjk1R1HEDSP2+3rC5pqzNba5jqLDZUfMsWwTSzppH
OUCWfD7496d0Lxh1y41Oa6/t5JBfBvWu01abCrZD/YUDRV8MGObr2QwvVb4hG6HazygOXc1ON3/a
ZKsiys1QxaHf1/5ty6qYR3JJE5oSGjDlfwg+k9y3rHwYwRkq7NPZCgT8KI56gUrC/wqgGhjS8+eK
BM7zGIeEFfbJ3J8o6LlqNbcJhadnP+THgvUN4DCrfCVHa45KJNJtjTUJ2bo9PmgwREUM2KRmmJNq
mam0djafwJe2dFCZimOknk8uupeoq4C+v/3h+M3r+3Tm9+A8NJmOgwl0MaHb3Tt7nReUv60B6Jb4
2duDbWyE++eU9xJ/nFZVeDMxlnXbQX3hHkDoMMU6bvypcoYtPQbAMJ+PYF3i2HB90vwIAPwJwFgf
gWhXnJuJHSkmAy7I1pMZ7xQW97LhUv7C0WKuN53dwFijQWzuT8P4hlAiRMWUHbhc4MsMsa6BxT0J
b/NLEdbH9eI5bm4UBg2nsCGBJNCGoV5K4e80mHgnLcMT9LbCIIInbDKbgmPJpnCPvkgrZA6inu5n
EbtGYzQhbfCaHI2I49g8mNmAjIsud91Q34eDI8AwdFMxUHbVYPa25PfDYZCkeh5MOQ+WUVVNkmEJ
zS1DCBTL0A3UsJRuHJc909VI8V4wnPnTUYjntc94tRfgFPsUcWddb78oTx7XBeKI8kEPsEoxvhaP
cECLYc9zNy3jeoHx2NACSxp6isBh5+JahvV9EAUz4Nz/0dzZabyA8cAZF0YIp9YAOOUE8sa0OHZ3
23tKgJBxTf1wJsPLVkFOrbizoj78FpJ/wPnRY7PGuinkmhESvC5f0xUivzNjD1Z0FtU+ijrYIzWD
/9ZO59fjsIeVVmo8GRXjmwOY4ObPmBP32JWRqVGGnWXSxBzwyvafE0OuM/9OTakVxJGgx63Xw46o
InqwHugeU5emY68EafPrBTgDmrbjc6tbOUxZ4ob+AXS9Pjp+60GDK1cA5P9/BbPY8Ky6WFuBkK+d
S+9snNbAPwOw1rzpNLM7uK1kRAZ3hpPEnUXAA6txUaJCKzbQsmrw/GzT1l0FkYV/pv5QEbCnpabt
03j8udGq7+BGD8IScv5tkJgqMpdSu9czHiLGPxsXhZk5zq8hrDt9sgci60FkZqJomFGyVMJTwhdz
ndbQ0EH3YjeqKisrdm1N0EudqsfjMbujsq4YiaWuxzdm5kGgRFJiEClUZv0pzL8TpEj6i/VACx5U
zxEktP3HLesaEL+96yp0MlKuaFd1Rq8tQTDNIJ2iUwF78apRPO4nGJRmu6/TFeOeDCojYh/beEyQ
zIlVl1cVskwR6kCYqPHFh2wD9u6DibWau9Ng4EW41jI3zZq5eYGd0iKn3u7fnuoUnaZwY6Q+K6fP
z91eK6/VPAR8nGC/z1CIcgu3D2koyMXgSBKIJBNM497Iax9WYFuYRvQHiO/NQ14DhAHuoR6fQ8Ug
L2NpyZjDHtZqQuvBfXp6YtM6cBDQJwM3TZ8J3LT3fiIWDIlOjB5B7p2OzAx4MLGKuWHJ2vMDWjNV
NZrSV2SwYlbkZqY6d1FiYUP/xQVual+ZD+oLJpkWv1BYAUnoKpBmZlb7jO10nYFhjpAKqZj1+FAv
faoTlYwWEg0VQIYZu65Eq7ZpnJBGEymJdSpNs8gpDdK1m6npOn40mRiOQGR0K4FazjLbeRT+NA80
z3WIiw87SJhemxyvhSDpbyRIzWW9vspOV8VpzKNSQoKwc0bypytToUjNTV40mu5dDUq8qHfbl1XV
rxm0YZRJOrrXDsPh66gf+hFIC+mPVLEUanf3oBA1vgr4Xhdaxu5ZoZIzzMHrJAj6ySdtq+uNgt4N
xW5I8UALvCyM+yBHwD50G4/nk2AbLYb9nIEvUf15sBhrmSY8Yw7MOVVhtG/Znfo1vXxf7avCYR+m
qc+SUyabU5zVgO407kowDWP8u2fPxIsmxMns1yyxUQQ2DaulbuYQfv/WB/CEqQkZtvDHU8sfyUk9
jXmKthpwCoeaJmEUJimL5ovxxK14CaDLSqr3U3KPfe2Qm+NCE8GiQYbRrzHAlmowf8gUo3idMOJC
KhVf4EjDBD4Jk4mf4krVhdW3wKeGcQrfeIkKasj1smIicQXTw/lAXbSF9pdQK0HSbQessMLsEEOM
OTFKs36TG9OfGtsItQ2436hUla4Cj3voRhv0+eA3mj5ez2j6SC2I6Tu9bUJVzgG8X5N0ZtEclrOF
FjYowrtqvgCl4jbhAJfy/37GMdl2YdkmoPm/6RdFp9YlMZ07Ran0p4bFszP0An8yhTCB4G+raKvj
T15r8sPZQl2Hx3XX9YaXkXPlSYSl69CISr710qMbKqK/6isfPf1IhHquHS3MLQ4Rk9yK3ZusUd9I
SdnFtr72KejdLsx0hSYjNaGztilhLt+dlaaudrcVJUgapNv/2RyO9KT/EY0DMBNGhXJxxYLl21MS
x/LSI8fkY0ZTaMHDUKt4DDyjI2SVFIJEkGykZT1BVRyA+JfmR/zkQvYCYlV7urjCEBBoIo8NIGOv
Oj4r5CoyM+gAXFTXUTRyupg7rTjVW+u/m6hKnApQ/1eu8PLc4Ve2MEVQQA4NUM7wCvhRVS4485Qi
jFQgzILmYEHjLpK5cRfRla0GutOLQlJaYIWmW5C7UQblVrYYSm6LLqnGAUAtyY1lYjklK57nmgnx
jyyfI82ky2UBjDg28lnieUmzt0o5AMuWg4qA8FdobTR123q8DLbklIEqzmQmH2spQnxgwTa3tUo5
bM0tRw26kZCyZw82j7gnD/ibMU9/vD2lL5EkV9S2NHtLGzxrHmUblCmjP7BBGeqqDRKYywnUS3mE
YJSNwdWoa3WM5RQvVYNhZ070rQYvdwI1LMdp/ZnDVkhngLuCdcFBBGAqbgc2FecBU91zkcqdjGg/
sEWIL1L9meREJ2c9eUa5MNM5Z56ZE29aH3fcM11uTNkhSeezI5JxLhtQ+XjKh7N8NIsHkzm6bf92
H6zudD4Ltr+PSU+81269UEV1GqvZ/gu1eyDYkNVeyfON/QC5XxD1QlRW/sa9k4AbYkM13bGiCqnt
9i5Fo2F0iHn9mVH5+ygjRX1/1nfVI9aUhPoZjQerNCxTx/3m2sIexwTPjfXLg4QfldvtIazmPfgS
m1GvBvVfhBgjWk4J78M0HQdyUJBTAsFstruXGRtCr3i1Nd86nEHpkB3+F0a7CDECh6AS+Id6WFbw
I/AT1NxJOadgRy1v8izwx14frx+Jwnc6xrsEdGDy+/2QBTm8FrbYTkklCe+NZsbOIq1NpbWuuva1
AMimLXHqjOqkCF+MU6uLwBNLYyVoVEIgdHMlaNJB6PgVcXpziE7q6qKjj4V6LJTuPSNSIGkpwv8a
8F+zqp7pguwunLK7KAW1T1JUJVJYaI1gTGh0pMV5apScKEv6Uy4Cp3yu54uxHEL6RZcSL9fdFys4
NyPMERTdqEWFDtkasVZeAbTzo5nR9K9rurqV7eilHf9/fPxkRt/Ijr6XOtRDGPApLqmeflyz5/7Q
00i66LZQ7ZOlMqxGBwJxO5frER7CofoLWmXWZPrI+qJXtlxiZ26ylNpLLEtlZP/zzyw3mwrR9Ayr
73HTzB+J+Hvpe77dkB/LNlEq04xNv+hSgUsz1U4W5XQvf7sVtWZ0O7+QptA7m/yQ8HYc7kwpqtEx
EAucnDwYgVURUQwLnNjH5698odPof6+lPS0s7e5qK3iaCqrsispuWz/NQYaCgxuGS8ag3xeNzqXW
LgOar6u4z/XZbI+ONhf+pdraV8nFNYaov+jz1pkmEq7jfTBAIsSMvyMsmhvxZHLRk2IU2R4KLyh2
jcV6WIwOT1/d2t4vamzXXl3K0jAKKptGQKpqjxMXx0YXj1O6qRcDc5UopHmzOMWpr993Grv13b3O
DqyN+1arWe+0O3hOv9990Wk2+1gXwFxD+s5uu8oBPC7ql2RkvWjId1O+W5caoi0pO/Ldke/dS34c
q9Bzjsp8hz3EnhYFpUbdSkoZOnl2R8u6DfiWmSrmQxMwwBfwR6s0H0bZgUyoptEuBWjBvEBmA+N7
Vxb0YEdq2FnUhY7U0FzUh10eQ2tRF9o8hjavwwKGOhZDZTzZappx7ZIMWVV3IHBuIcbhO3O9z13P
X0N5tP8ls57Z4cQIdJ3jz9h7ia0C/ce/XrJeatar8O8t8lskyTi/Dkq7AOz8Wnj5mvHGwsAw2Aba
OY3jGzSxzS1GbEPHa/g6BzYjyBMzeh7HkUXxGrJTgNwiiR1K6h9/57ECQvMXrEu2FWBsqPPuWfso
LlAtAU/9/gG27sFWv6080tL5/Yp6hlTGXwR0lAMCLpuFKYtaoWvbwla2pBj+OGL9G70jUxdhCYMz
TJFgsATmbe2bCtCIDVXkIYnVG8BeKnBH68uos9O2FbB92oy6Ulmp5NZeriy07Hhc6jlAnzLCP0XR
yM8Q5ha92ZyZSUmsklYeOa6RbIWXOxurlyEJC8s0Vy/DchYWaq1eqNHswrAoDPaMxgQjwzfu6q0B
fSCZuu15kPHqlWp2Kupn5cFYXr5UHSIwDVxvAXBTgBsEXGfgJgID37PQvTpV3RLoJkI32gzdIug9
C03VA3SboCEfgPckt17nbsLm2kBVHPwHnDIh0FljE5jyrEn/tujf9uYO86MR8I0RlBhBiRGUGLW1
P4TmV8CtGruPcCt0VTTcSuRxI+FipuEmHBtFwxDHQZmXI3yN8W6lbu3Lg5a7IB0johAVInfpIofh
yGuYFSHjaWAMksmK1IilNDWuTRqrF9LkuDZprl7I0OPapLV6KYcg10Z1xOskT5Frowame97EJUkP
BoRwBFQpkieXbEpJlz49GBXCtXTBDKnqki0p6dKqByPjNit5ojXl2lRuoqkWSmlE4GhhqBTdknTf
a32ayFF9E9biFtDnJhAyfDc3kxZ+tzaTJn63N5MGQjc0dIOhuVRTSrWkFEBj8K1+U0M3BbrB0Fyq
JaUAuoXQLQ3dEuimQDcYmksBNO6s/baGbgt0S6CbAt1g6FmdYuaQvV4mj+eZfudQ16dp7lEByG9Y
+Ab/zsM3M/BNC9/k33n4Vga+ZeFb/DsP387Aty18m3/np57It6c21Y6UGWXG/Gy/jKx7cnWXMGrG
DH/lwEd6tFSxGSz8lQdsuYBmlPBXHrDtAprhwV95QHdg2XEVh6VHtb42FOoGUpByQ1NuWCg3bAgG
tnSXhgYbwwI2hkzdTQfaoGRYQMmQqbvlQBu8DAt4GTJ1I2n3UMSivQ+4DgZV9hMyC3pDQlenRcoM
PRzM1Z2Vv5vO3y3n77b9m+rcV3/nX7Q2PEQrZSMDGdbXeQl4SBU2ubHOlO4hDdjk5joTtIczbpNb
60y3Hs6vTcYNcEAThY3+TG3wcCuWvRJaBiIYMJEyEx41JVZvAVgEAyZUYLAEzVt9uwgtggFTa4PZ
5ojiAO/lgam7WyvLO51us0670qCxeqlmvdvEbRMowBsQzZJxdND8iira3eaerqJhq2h9RRV7qH+S
Kpq6CpZXUEWmBdT1R85/qNpkzzs+tcGQHhGupRB73ulCjdUKif+dLtVcrRSLAbZYy5HhIf8Pfh/+
3+3zdP//6f5//v7/br2z86LReFqn/373///pt67ScfLbBgBYfv+/3WnvNAr3/4ElPN3//13v/5sH
YMpv+k/6Oytf5F/8goxzsR9vKT6/bcpDMb04ul3wZkzxxr8NnmQvFu2rDfSh96fT7TBK5vgWHgXx
wcRaiiMpCS8mvlv54GBcHzlrffDvj1BJfHYT3EkOZu3V9c384Szwk+Cv/nhOTsbaatPofFlfg6PJ
Qf0ADTONgwZ9Nw+a9N06aB1UEaB90KaEnYMd+u4cdOh792CXAfYO9ijhxcEL+j6AD34fHhwywNHB
ESUcHxzT9+uD1/T95uANAGh9aZh8Tx31bhV3z95hEFnNu30G/X1Tf8NXzanr6Ifv3b56tUdpBPHm
jaOEDXs3x3hXIOqlUr25q8utkG4c24FDgospxyhCBn0AofMYKu9fkQ5/e5v0b/80l3nfRemJF6Kv
BN2phhIXId4WwT/+Se+181+ShEp950orJnUjfY/kUzAd+5+P/N4oUOgheoNBJoPIjYmnxPf1Si4n
b9HBK+hfpUlFpfPpGKYbr4iFkTo/fy+u3W69xftv7t03EKc50pZ7r4SfmQ3/K2AvbOqSwud0phe8
Li6Lt75OgjunVQ/rzdRZVU6dFbXpdpF9GLCICaCLP/ZVMx+5Vfs36roMvE5AX6vdzl7G8c9pSqpm
3zz4o2qLdnWl9IRQIFHIyABSNvCqau50cs8FzTLDqqgjvBh0EPUxirHrNebc2sm8V56/gxPFd9l4
yOtrNzbgm1zxnLmxMjkg6ywb8VisWPhANb5K+mofAQRfX8RmFdyQt4G968vQ9oGR+E6iBwOUDvwt
z1szKJQnS5qOCvqg79SYiOIEdnFzaUKJQ52HAbQe2Er1nRp87YEnUZfCixXYCcDlrAZT55zuEF+8
oJyFQxdY5HYpxkzsq0EY4C+J28HBKLc5GCXdNS2JSCnrKV+tXVNHjn+5casQT1O+46ATGfJ0fu0m
lj789cm/e2te3BDIzPB05hld+UhSwGDi3Pnv6Ue/6PpVbxYnfBe+sf3p/Fyu1ebugiyoWI8S77ub
m675K/BfgwQdZiVzi/bXXhzR64998V/fp2jXU5scxoFfhELiTs9xpLwfVGEN9j/nTc6j/uzxi1eN
jgdwF/Uu6iik1sqj4E2jPYEEXI3YPlso5wMJY4Fw5EBmkwjKDJAEGti5ZhhZ9FZ0QJlIMnzpXN80
v0Uj/8uXHefmtoQFIX/628pDFrDRXgAJ8gFp9m7ZJIGx90sraNFVdrKGWUQuu8J2fdG1Kpvbys8g
Z4g07jxMg0CZW+jSwN5jDaCCjBq4hYqP6tlPoQHLyK/xxioGvzwHXpigZHrqz/xJ4rk3ePKXVq+V
S3Dra3c4gVSOAsJi+EcozHMGPYJ16lDf2rVMeGaKQ37NoTTPsVdDXZVKBvKWfLEe3E54GBqqmiWh
FuGhotfTc7ymfn8V9sfBlQ7iD/tpPcnX08rV02juOdXoeub96dXU/4xPpF9hyKV8Le18LTu7zb1O
W9cEtcjTXFdYWx+dIAHmw2FVxxEWiqjkK97JVdxpvmi0dzq6h7mKOf461X+FN+uuKCB5vs7Or6tz
FkzitICB3V9c6TwK85Xt5dHpTu2CyhLqXb6mF4WaWivUVNKlgbkS5RQvrSiJ57NecKUfnIgjoEIb
70aHfHFvr5e/qcdLN7HbexzhDt+P75Lt8pjTWKFHMRbI9X+33lDff3p9cPa6qg7en56oUev5qLXd
fCHxKFLNEVCogGGTR0ELcm18nSu6+lbFivGCIUYPc2Mh5SKJjcJ+P8DTCshoQ78HpXnfBAToO/XL
3hCkOMBVjuRdFl+h/O6h40a8Wbb157yLMe53JoIwsIVs4ODchcNv9lUxoPEjVw97EucOuWU+Il7J
hcYF9b87VrY457J1VO4aYu1lYdkqOqpR79SJ05MPj/RVUYzcq4dYmRtKis0weP8GDn0yMphxYHCH
FFIBFtM9nPCugF683UPYb//j46dtPvhxQBCkKM/cQeUbdaPtNNnYylyVpDME6gusN4XzusqP0Iqn
HRDqbzIfMRIlEtdI77WScFFHeVyj3DlF79LJeZ9O0HJ01kX4ogo938N9wmbxGL+mO/kKCvLRLU0+
iJ3UiRZmhltyGZ0HXyle+JQobYy7c2ckSy7WaGDustP/vyvumJzqmao+JMOya6uNxlarif/fY+84
DWqv1HNC7lrkaBvTNyp8y3RxoeLF1iWwQNOPwehR6vutiyEz12AXg7mXYdd6ow8cz610OrkI3QE2
h4Y8RvluKb3HqmFABkfropktkp1zIHvsgE/tX7BNlheefYsANwflbA5b8G9TaFsl8zAVDQswaB/V
ibI/rK/xbZKi7gn9eYc6BNIQziMN/mrC1/ezeA4n4uFfOUDgkFyjh+QYPSS36CE6RcO/bbyqwJ3A
+OnkiW01eqZ+cslutFC0o++mfLc456jePMQU+H4j30f83aoLxNHBC0o5OtjTZRothmm0OaVef0Gl
4PuYv7k22Pl2qiZwBXcWg1dkBWGJI9azugVnWF+sON98TJyHkxOL8/SopmlOH5Uu5IqbhNG4T5Nc
R+z58BnmmrnBSIEojLzPzC9ddozoaWsiGHIdrMtV8asItyGPnm3BDZG5JM0RreVikHuMyG91MbpI
heKqaCQk+TMEpY6hi+PmavgZN8yBCn61tjJt8RFhSeGmW7hYNNHHC2rFTTnUMeMcmGYOxlaGIeTy
U8HYBa5hhD2Zy1LIxq7MmiNK0nT1gz4IpUkKM8Sx/korePMG14sccOsPFa5gBpv9MAZxlOXPaBDb
eT9QJg7t1RCXcNLVZLKlRb8tdYox5+ib4uoOZ9MCG2vUl+sKoIyoFvYeB2SlAvOUx6HbXXSPIPQd
Pw7dId7KyH4ceq/bqGtw7Hj5/B5AZ2fThdmHZk6Qmz3Qmgx6V9MY2rkCLjLx02RB2WYrRxBYVkvS
IGvfICXIZAKrR8m+y168KNsrj2T7t+fnp8/xLoU/nkaW6VKPgK/+efRn+Kf1Z7q4YX/8eRv/aeI/
L/78wIUPUbmUn/omB82QuivLkaprEWJw1qStQO92BrZJ/vY6f9HaqTPMIamWFkzFTmYqzP95TlCx
OE+u8CWUAA1hH4/OTit2rRwreiUDpOLgyh8PY1j8IzgoeZnXf+IZRwUF0IPx0GGddMkIL17J1tOm
HtGGhEdck8L/0rZX3xEYLrHnpO04UJzecf5t8OZVjgIM18CdW4jJpt07cMjAG3rBLA0HeLZjFQqg
ajI1qGm17PnQ8A8Q+SmzYjmJBAikx8/zmxgnvkVNZfNxTSVBElff2WqhFHqTCDfWOdIOFMV3fi92
Hq+TQYUwV2I+XIC5FVrNJKF9ydGQTJ8k3XTq/u2KClkElA6twt8InLtDYqXpwL3BiUlC2XkRAbSA
LAHQbljlvOnYXUwNXkPT5OYKaSG4x2dmhsHVJO6jOVIopXnobDggbyAfc7cckVUBTZBX4DQogGIG
n9LaS3FBcI0uCZ1/pSX5GHCru8N4btXbC8cMvByBFy4dy+ubxFqaD5W8bgjj+OIzZ+6iUt7hLE7H
YXm97Xbnhd3X6Qacw7f1Pg8Fx6J9ASEhxbAPwJ1gSziD3WDhVL+oLlcLV2haMer8ldERXZGOCGPZ
JQukz2ZODCnTkUFr4XiBXEqiM242WSaBSdk44IaHtpj+RNkkpCX01MyUzCkSbA5JeyTmciAmOWux
NcOWtxncz3mjsxLPAjhXDrVy/ntoLd8IA2fTbAm7MosYsTKGJjQkCJitUdynh3fn4/HX9BMndeUu
ErDpHWeZMwTBaZXn2qi4vttb2oIk0jlC8WLHXU1lDaGU2TDKl2xR8pbucAXNJTB7DNJaAKJFEQCh
W6I2Z92ocUdA88/KtI245YuFUYLmkCoOI+84JNjNRlqjCD5CYFTKkBsFT2XdglSnNQ2/XSyfTEge
epLPVUKTvRmV0BhUvETnbM2vCkSEBP2gSAWNBhcEx5eXZ32Jfay1wPlWANdOiNychbokPMQowRAQ
7a3WHioYmV6+EYIpCTxlHtTAJ4p96lbupcYHpAiJzwBLwCMqq7x8Ccv8Z53QxIQ9+7t1yWfg9hYX
fWW6tqwL6QwQ4GOohWIXrkXURspTXV3xJbr70MJpknR2E05zLK+ony19YhzFaqipC/9ttZqizcKq
t9DTBOXXvoMCDX7JQHibGAaLfzHcVlNGTHbdFcdsDQIb9qFjoyR7tNfccrbnnAYocOevwOq0zkVq
A+xifXxDTyqi2zPJe3l/EhNf7X/1ADOqNv2uIvDkxYily5PYNEMZLK+O3kkIOIQ91WymumFI+LU4
gUpoo+fAIAm+5HCf6m5K1teTQb6nvKmiMUa7TJASDh1M3NdIsHtt9JOShrGxgHw+bCSWFYaHpcar
4wVmgovK1VFBjdypxwyq7ZXbq6/BgRLDsnk2PSD7sGyeTtexmUvbAfyJ9wnFUYIRYd5aZyVUFzkG
2bVMAACqnTyndigkMP6k7dK89742WgE7XA7lZ0IKVb+zRSVf7rsNcZViaRNvLy68A+PiIpdcxYN2
uTIjaLVoBOakWToOuVVMzxK/X7XneMKSnt9o9sq/MGhsl9mB1KjHR1mvSgZHGe6o7XCIcG8M5RKk
lBKd2vJ+cue4hqbgae1m5Qm60QR841CwHrNQsQwOAW6Ykt1erl3PAv+G/34w0Nh3dmmFEyrSEZXc
N+Hh6HltXL/lXN12rnuT2Y4WtKi7i61kScV452Xld4lUp0NH4cF3QfC6Mk6aewdb71kYBT1vG9/I
hKJ7lpNdvvwawc942VEWGXPLHpClgIuOm10X5YeuFh7yAt4Rvyjzl4NW9nGZnh/FEQYoV5jF65Rs
/h+Od+TNI+1tiJKgKwGK3CeynW0gI9XpNxL09y+V6TbkKXB32vTLaL+VULdQDkvHiRi7lm4axFsc
qW3rcfFKSwG/nTTjGrJwHvTOmrcVU0v4J4lAX/QF9Ud3xVBaDYUtwTR+Yzzie8IadfOGC0gC0QHe
T6i9S2MfnwSAIpWKWc8yCBHHvlKA+m8Ve7Q9rqp689ltkNDbMXn8/uEEla8RKXJTSf2W6SRDpJlL
RkNhIrmAnkySE2nosl3wDYjsDi57xnD89bu3Iecm+jw0c8IHtIQ03tzCqjNEvsYm7+XNII2HZtvN
oGVoNn+mA4fEhS4KiBlWKjk5x3mQPoOiwyKKmAmuDRwUCSous3hoSECsLQIVBNi6nBhOa0S5pt/4
q2w6GROX0nm75/7Tb52lxAzx1YizKZB/is8n9avfJub/G7g7MdukuwhiS/5LHEaWF2xsb1QKuUxd
pVkaw6WZPAzJqpgXKSf9HXpKT8QQ7rxzrZoTqmoU3Ndek8fgeXzG0iq/U5l5pA2GEw4+O/vNQdQn
1zaOP837ouMdpzdZ9mZHN7rpLI4HVf3eCogb4faM7luQs51+upMt9NuwK2TeOOBw/zYWsNbLuK0X
9DKyP6/SdQ9D5g1iVVDFYERG+/DnotcAeCCZCyQrxP83XnwL3gF43OvNOEbRAhnEtbOMe43jupPL
Jc+a9V/jqkUVHpX7axUcz5a4a2UczFzfrYK7lutjaD3Z3F3f8Z3MveEGpb5kXmGz7ondx9wbM6Xs
620lZbTL4oI31xbF/GSUIWXoN7ryvC2DL75y6PEfFCIDpDntH2iwWdGXkB5zIITuhhzriiG4CF6k
01XiT36lKKRQWNv5+4z4PhFmvVL5nC8rouD3c8UrpeMVC/zunnk6xOwq/nmPhKwlTmGD1qLHHTnc
lUeuXTSPzAiFaZW+PsTH4VKsW29AeXMExA+usOZexjNtVBa68JqDkjBmfJIKR6WVb8kpuQsnv5m7
MD+YYurKPD0qjWXp5quqh/oRS6ezYBDe572Rm/T+xujgsRXUbOO/HBPXQNs3UHRS7sGO7DJaXnDB
UlpeyBnZSuBmzS2Hyz73srzKDOiSpWTKsLOr81bQMn9XC8YurJkhl4I12+z3mrDb6x55vd5o4QAb
K3vhyNCg6W9hPrJv5aAgaaWZ7KMneCuzqhYIMCxmfg356nsfVkJcTYJb3RtU+y3kLeZt8Xoq+GMA
KRg/jJuilZb8bZb65nyFywoAOw4rNOE3aGttoU9f8qiPSsUIP2doZdG7OVTM3sI0QhjM1dHbA/h/
s351+vH9f2Jg0ysm4dVvYHAD++KOrOsFsCuo5gpgsUbyj3z4pQ4MOTcD5yGoxW4KWek1b6PP5YpE
mKzkr9BL2CnZjj7njpDkzf/iLpvzPTA+B0Sw45XaDsYruSAQ2C/2QEhGq3ggJCPjgUCz7qxKynzU
AwFgHvNAAJDHPBAAZKEHQjKioOJJ8VTqdBZEBOaNJWdRl9Mge+cTKR0s9elTjqsOY82cIcsawktc
dOG6/C4WTYB5Su5XvAjHr7i5GmOes29k0h5/GyKjGqY5dVXDNIGOaphmq8zej514vDGtUcYZLbXs
F3fQnKYOD6i/wli/s9RKW+xw0BvFQf8s7Jd0RazwBQv8cona1Fjl2/wOi1rxOQgzfGI2fM+MDO1e
syL6X2E/XqPyu1m/JdlxHTC3SpL/jQ3a2iZXptJttciSTIVgesQe+4h5s3QYxrL5NWNYX9UkmSw2
SJp62+we0zH2SFF4ZlXkjslxiWmx5ET4hziZ8Pr76qNJQXb/LU8o3Cd0W1v1nMJMxC2w+PzPwAcl
R5dHuFbpScTVCtCBZOX3bJYejKmP4jxoBOGveut96UEoj4MCERTPQ3ZSXHybss4JiYLcLD8i/Y8N
WvoU//Mp/qcb/3Nnt1Nr7+7VG3utp/if/37xP+nexF04C37LCKDL4382dputVm7979Q79af4n79v
/M+yQJ4mcGc2YqcbixPdzv7KirkGu3lxVCkl7gE05Qz2IYzecdyZ9xzY0MTZrAuAf//j8ekpu5i6
AHt11kSSj9v7OBoq3r8UDidIFQr4ifLwuTbVrtXwHhaCIqS0CBVR0Cjs1REdyt7Es8l+o6rehPdB
H//AgGL7Au7V6yBon55AR/fbh16j4dRoY8SZGl8vqdGAe41CnXZQZyOcBxmVRxHjKl2use7UeDYN
o+efApJ9+s9BNjod+UnwvNhRqu8QzZ+mk+0WThzet8dBUEunjL5ZgIdRkK3QuK/mEWG1zx27bWQQ
jg4WQ4yt1fNns8/kd6eOPv3n6flHNcA7VxLXrtCEE9OOEigmHB8uhXos6WSC0JWFoDNpRxSN1nmn
09wM6d2Y6eKO3838qet+4DoFwunW1TCFEfkw+GUIIIcHwUFNaeJiMoTqZwG+nNUH5KUxEXathtTL
WlY1hX5gtKMXGNDg//t/G+1aw1wyyXfYm95YJLFRJOe7oHr50Vex8fNY9+qaoqraaGma1tz56tLa
2eerufFgkAQp/qhX5WXe/VsffWVQ6QfEiyNfX+N2geL++g4PBovCo9nukVqUmhMlB7rANeQdXKe2
SiaJSvISYZR01SCcJanXQDgxBnht/IHYQf1rQ//w9vCvxE1OTPIF+WBwxiU3CSP1moeKB0vvn2HN
62uwush/g5QqMiFwSs8xF4Drz2ixydjaMr495xtdK9v8pLyulJ6S55JbW0quoHJMKekUn8RgVgVx
HJEpM8vkWeDPhgFpfop8dssJn1tgstsF+K2GOEjqjpl5e6mkGVJQSJ/2deK28jQStpQuY5wkcQzU
oIyj7QDxa3P4B67cE55Rl0YxssPB8fG7k++VRze21+kl1BKlRL7PW1yxFDAnc3rPVKZTbA637ccv
PGOoxDbp/d1Nr7RyguODfjFzrzQ1Y/ZctVDGAJonrSI433cHNOOr8ttMYoaJEd3RCR0AmtvENZgD
0qoQilQUlLKOYSntlJb2zUSw/NnzLCgGk35Wv2+9MdEsbR6Hl66YAF1AVifzyTXuiO1DOsnP6LF4
P1XlaGfOlfu3wRVmKMqjXcrleqq+qMaO4K0s22FeiybOMjMzS0LuOgRNsUyGroWGufRD/plrfQ8y
t93xJp6Ub2J2F0cLSnCPIbBh90LpKYMlmRn3ImRukzIV2RuR+a2/xBiiS6FJpFVHg4hJuqhfPsNg
pBV7x2f5BUka3hjHNnJFQvGp1zwbXzGzLdAt/YWaW1jmBraBd4ao31jim/3Myl/au3lkDNcyBVxK
d4xtKTvslejo/k3TBQuJBoRekBEJcyRtqyGqfYvZZX3TdxCoXyhrbVi9f1HQEAOf8KeqcntICug9
x7l9b30tWXVAScmAJG2r9csHdGYHxJbJFTtOXCIv0ZGYC2QmPNDdm2FbEpYJYzHiGj1PWNcx9CWo
enzzHsNEEk76gSMuZbqkryZETPuCkWgLschVVEqx8ihaMhzeXN2TgeP+67RgdutVe7ygw1xD5ZdP
IyPZWS7YVzJygexijVxOW8aO2EbTjgCudsmTWpTDZERbTrbhtrnN3OaN8fSE6eWsBycm4paJQiuZ
8E8KXVsxhjPgc053BmmGH+G64OmgV5BhDABgyIeEIpZ+6JJKHMEWiHHqtXXLAHcYmHuAsFf44PLy
CeReGbMUgDtXKxeh7RoO5zJO3js3jPHJTFSDOjsmGmp+XR+aWWpqEjlhVRU282k0rtRBS0W5DtIF
SucEteBKd4FnmM4Yo5u+Tpff+LiP9rjb1SJnlTJkF6H7cbd84yAbCkEHQsiGQkhMqj38dh0hg/Lk
Fp08WsvWUCs5LLxKWDgdbmRC/zp734mN2HYME/tZkT4Ij/gocqBlqu/P+vawq8/4Tjk1C5IplAqw
flwnIIOg9wccTlA7dY03CmIYrh9FeCsrjsafVXxNmg/UUsSzPm3e1OnnGEKshcRBQcvc+L1LOu1R
M/bVaHNQFjGFslFG2c1xkeU7OBUrd3DIb9fSQkntCElMTlcmJmSpwTo0SEJh213SCw35WB+SBX1I
dB8WnsMaW+2tBgdBxBA98nef/t5bdljYq/9sT6v1+903pDpYUdDno40mNUf/WFdeCQEu7ofpeGXh
oWuRtG/K9xeX7y8pv+AEo7Tu5rZRXqpD4UZb5KrX5jCib5xSzfyxgRZIhidfWxleB8snXYhdD9dF
oRz7x6vBODhfo2sTPjO6via6npcvFWe7Nb1UUWlFt+4D1FgVCVRvKsWbFZG9WXGLtypu8zcqrs1d
CmnkFtiiMLSzwB8bPamcNbWK8C9nH0+2P50e6fNPUSFYpq0V8aG2bvRVaux/xrnyGrusAKx0MVMp
HBZ9uB45uAzGPgbEwvmDMSTTMIKvG1HxVjAStRpN6VoNnZEah1JZo1bbw/pIaertSVOS+QIVkJD7
gWNYn57AUVq0kU6FUAX6pkh9LSjTuRRPdS3wTIPZtghIiT9O1TxhJSf73+kx0Iu4XOk6acTH4/gO
AK8/G2Ry455BcrNWh/Pb3XYQpTMQ14GJ3wbjeBpYDfPB64Nj8aFK4bCqA/OUTKE3mv5g3vuBPW4a
90aiVOZlZ5Wn08hk/DOJI+jJofsyifO2B44257hPqsFpyf0rar9afn2CfF9GU7yB5eh6qoROvoEF
jcGsH4bUHpWxzLBJr4+jZUOThAHyeJzPVINfKEeXzHHgz96gtlQrBa1BgGkLW7Hkpe+jmSJOBX9X
nqE7Wo0YKx1D6c3YDiFWCjK/7FaMsYJ+d+C3tlLgb/MK7jSSe2YrKN0Els5w06hSvJPWtpxAw+It
tH1D3lv6IlrZftXYpd3JoQJh2+xX6yBGDpSY1ei+uDTzWHEyXnQbLeqn7rOb2Wh1G7uXPOWZ9F0c
m9uDEjXPRyAmM5PCYfDGHPCsogkJe62jIui7l+wbY8gHpgPNUXw/kzyPeV2VtJNbVyDH2s0iu6xs
7flV5jz8wz5FBbUQVEsaIQqFgb+sMugbORHY1HaJioh1FxwzdZm6KHHZbkZflNV0YGM40RXLBSiJ
ZvG/hQPkFi6PtnQFOnxgH9+qM8XwcXR8WqCxaKWttnq48RdbdJ0zt44ATi1WnmVIPzMzusdIF4Jd
Inz2Cn9yznjy/3ry//od/L86jWazsbP3tAD/Dd9/BpFjNu39K99/brSb9cL7zzut3Sf/rz+K/xfs
0J32Y287I+UsfNx5ucvYG1QtopTJh2DjoIR+YpRHCtlcXlPyDno3Kp/Xkrw3YVTIa0veJ2g7n7cj
eeZJaCevI3kgzf047eMtMZu3C6LVGzitY1/c3pNF4KDvT0mRqU/L+NyrOEmguN5Lx5+1RoF0l+9O
bzsgAg4C9eH8Rziea6chlPE+hNHfwlnAp1v2t2jX+VnqfDp5ydF71aN5dGOc6KBAxzxWLSeMDybY
Mr6wiyOQiFBfnMkRhfOGhHmr8XtzNTiZRxgox0yUhkuDcTAJUpAI6eHuqp0vrbp2QKDfBgJmzUDk
GuuN4yQwgDCFiwDxKJoaQDOfXbdNOPQODYiZ1q6taxaAgLpBb2bT+y/x3WvWSQC+fCg1pAe+Lao2
6GrBfnzzXdAfBvvJ8DtaVfuj1ndpGMz2G9/BMOHfn+IE/sWmbQl8kHq/3rAlorgfYAIXud1vcoEe
BqQpbcJUJW3FN7oRONiM09G+U7kuXGheF+IT5of5PSFHhXztsh+QXSHoAy6GFG8PzU+zePycQnSx
k0BWOebozlgbRo4WpmLrBkjGUr0ceTkl9ucZTeu7Y+MReBb85HqXrq8BXXGaTjAUbz0BqW2h+dda
rWS7gH3FrkoAQfn8Awt0N2Rn3PgHrClaLqocjgOXIxgHpVe6QfkpYPxqIYJpL0Zxk83WFmJNuZ5L
RbbfZ1iFFJdyCRVkLOVygp8w5+jcvPGrc3qpDM7PZcCQfO4G6QNQWfLerIVTv68feZdSX8QG/DJ3
Gt/YoLPiAhOB1uPgwR9ArEKY4tmUrL0LqwvDMiUQlcoltU5XUiO1bepeN4FYBxXsJoKQda6oSR+I
VU+inS2CuuhCHdoC+ODqmCVqLDXLq4ojdImOGfZPXFKoZjaLYk7GNx21aPs0Hn/GCADolnrw+gzf
Ntr+/uhDVfTTFJvLKEPX6TFPWYEDdErOKFYN97NqVXpSzWxSMJ309pbddkR/TGqhdXrNxx+jb9CK
WnA03xkHWSYgFwH4eHqiNo9h86L3Rvm6dFaHNDCocSJtFbRFg5qs+IoEL3K3vbzVH6O+vcYaBt6G
VkR/i65PvSCAjXDi36selofEjWqu+mq+dvGRwJG4b8BPI226aDVpmLUTmKDTk4qA8i+0w7G+trtP
l+Jrr/EXxnuKeoFJJNvlCSaxdpc1n+KiEqHaauyjLH8Pe9wFcgt0cv2ZbQj8ZyIsFP0p4VfwE//h
E9/kv6c40GbFuvJdYiy1iH2jsjrSzlYWKRWBZB3poIbsXCc1OIlY+lLFLoM36X2sQU3z/MoKZTr8
7hUUCn5aBb5R7zbaVID3jeVBP6RMu9voZN+Acsav1bcC2+lS7YZCWBQ8OEYtWZ9Vr+h8/PPPbJQg
/P+svYxR2vCBIqEa1+MKkuSpRatnXjJSBN/rNujSJ7bxOHSjySNk0uqlhvrQ4lJD+4rHEWGQDtEc
GOHLiliS+sJK4QWOE1TP21OAYC5Jv5kHkC2aqZw0k1vG4FegMb3GfozGvMqwm4edNtk+6JwCZNN/
LYeSfDDEHrJ+3qCxQFb6vWCivSSGIkD2sV2dUJBrxT/KmDvdeJJQ7h9fjOTQ3QAOvFHVEkJ3AyNM
akGg+4X27O63/Spt0fQH7MgCRVtwd+MfVdMVd4Ww/pQQoeNGDkq684+Nh+oGN/LwDz3LiLXzOAVZ
Di2pu+Jxz+PR/vdcHeIujM6Na3n+LEKIs9W9UhaaMGh+7Vso2imB2zq15k4yPB2m7CtlofmJ2HtT
q4Hip2tNlU461mVK5HuYFirKOMubgtsmn5zjH8gh/wQ2joDIyjjAO6NEGih9jA4kH4bfpuf9DJxZ
RDqlKjZz12lY2tR+w8sKF4U2U956Ei+rgGmAQI1ss9DiKhxHX1NB6tQ1ZUKRHgeOKCS2K5Rnyu1X
Vf2gC4JkxBotzFTVITGBbfZkSLCNf/AKq/XSf9BbWOEghCrIhpx9AjwbmFTOOzEiWIsfIr+4vV4g
vxTcoHUVVSvWWAkmLzl8FSMtFR58wFqGe5eyTp6dK56ga5pmudy/0OZnx7bsfr8e7ZcHTQL6sv9q
Ug1FXopu82c106IwbxjLBChiBPsS9/4ZFKp89zWdsj5v/hiftoTZNpSlqUrbAlODnpKtholCNhoo
WeNjWu3ovIAoHdifDjkgSTU6q3dTu8RyDxzB332M5PeXHaYWV0iKNaSnjOyAyDSCw1fQUTGwjjYW
CzZXRyVbfa1OQ3s4EkNfISTNNBWRUN4ThpmkYt/smw6t3JfM/QrtTz4Jk4mf9kYbCw4YK4lQ2KVy
wSnfMegru6XSy19oaEZpg6T2riQ1KEmLHd3FJt+UpPgKPxLxk2jplkCT/E7gLI93l4Oz+E7wIhxC
gTJmibAdMavTYxKMersDnY38CEhS9kX7rISkK+2FFEboH5E8J/WuV6/B4XivVq+Qo+rx6TsV3Prk
Twhl8UqSdknK1E5uzmZLGEC3YYJy12BKXOrsw97xHK/kXjR3OpeACvOi97V90ZtaoBiABHtxfYmE
8SCud9KkZxqraFab6rzSZ8K53S+sNukZeWNt6lbaq6jnih44weq299VUbSpU+gO9DmHWCpoRAHuy
8j/Z/5/s/38k+3+n86JWb+3u7HV2npbmv5/9fzK/v9Lmr9/MB2C5/b/V6DTz9v+ddrv5ZP//A8d/
Edt+GBct+2sbUUCZoh6j7+d+Gk9C+oncJmv/Z830B//+XTQYh8NRytZrnYFH+k/nH210GJAr6O2D
D+F4HCZw7or6TiUaFGF36o8BB3BgA3EPgJs7JJngm9GTMD0P2a9gX7V2yqoQAzr0Hk4kErTuCK3T
qCN0JfupPMeGkZW6+o00RYZsimGPxak3Unp5cYK0pStiGcRYLWfB0LEJ8oFCGekeY7RG6UGqeCgY
JhCGm8aEKUo6ns9IDcJYQKSEkXY15h6iGdhXs2Ac+tdjOMPFMxAZMDrfYD4eb/fncNS4N5Zh6epk
Pk5DzIChxXhnms1Fz9EsJGgTm7C0YYeQNYya51bVJoxJiuIp5v7DXG7CAZ3VPoD0fo+pRzBLmLpJ
yUc07bN7tLmgUVTXObs/nA+oNHo+cOqlxdkMCMTvf1bGiIzWxDglxxKMpoL+uTxrin+vr6WmP9ke
paZH2T6lpk92pPOIA+7k+rUp07y+Bmc4fywEQ+1q22wU3DEevbBvPK0RcS7WUHNPF4A/3VtcVNSm
zADecUDB/hn/RknfeXmZbxvKXHTl2T9MMsjtZqrnLMByV4ZzE3gluK6qTpvOc6mtpoG/BRfdkrIa
H7osXlGryczvM/JhDeFP7xlmfJijaryWLoJIGUIbbg1SvUTjpqKQHryp1ethuGdHk8fNmBN6Pxig
Uz4nmqO3sXNjBhGYnPqePVPfQJohMf4tJIbzoIdX+5sfpl4lE8vV1qXPZ3TmI+3PtKpsvtTDlL1v
My6i7qW1jOf7Rge+8nJdjKBAV0u1ibVq7gza61xhXHv98U0pUjkS+mKsahVP6X0z3dIdVJKaqDiI
Yp3yUpeWEMcIovO28sZcCRFsHkud6ufjzCup+iS7xhbiBWra6YU0gfeZtWeAVV8mNSDe/ifhpZ7x
nqqy3bmoxNQjllpFo0r90GOhO+4u1g2s6DsKiM/0gbYMJ8SU1kbpWaH5YCJPXSK31Cxrld58K27q
TM0u6+IULW++SzjZqwitp2W0nq0BY6cvqyCz7DRacluuvOX9E0+L4T88TvmBWhRyRCnXlhnUZdVj
SY0fQ7UqsIQZolVaCZI19xIMXgAcGs2fCYcjPxgOz6UGzH9xM+8q+wYU8dk05pdYXblJV51FhmVz
Bn0BiD00Nm9QKaWWODqAstMbRAg+ITlBf0e9exTpojdC7RGtNoqwy1YrKm1YFKRcgSBxw7jXo2eg
y+8wg2i/H4wDfGJCQ1SlHrpvr9vZp6dO3Gd1pYu6MSRUmWdWbJn6uBWkLsh+ua8L8o39YuOJtFxs
Ovusr87OkPPhDOa75yeapvMzU475dyCNT9C04DrDFDccWiC5DaNsDegeksMELdeaFY7sxAT3YZIm
PDm0iV9QAZiZbyTLbAs2E509hDMNmGHAVnSf2mlmYKfFS8H+N3q+7SvKD5npp5JVt7MV3b6zUDls
xH1a0+HZrBOxPE2JmY63kA5w4W5vOmi3Tqoqp5CJr27ewCw0h/u3qdXs6AVCsVt6ni6EBq0LUV3P
r52pVxK5W2Cz07itGkYmyi79K7Vfuu7LmZt2281aA8Tf+TGGRySR1etzZ5EtlRO7PYQdzwN8w84e
WSok7ZbwGopUNMfYDVZ4H5CNyGE/otlOguEiFoATGd/VzubXHkDVmMvydgY/8bhkGQX8lnOSu9vp
A6U8UspdsLOeI2ynFiZc2yq+QhPfGSBo2nZiE5+R4CffdVcg9ZXKnIGF+GxhJ9OurHlgab2PD0Vh
AdpqrL6+uHcg5+ChMZMBzPYC2k3dfVbQ/mAwP3AMFXN2plxEioPMRX1CXxmtuA2XsEPDC/UMlK3F
8hVYXDU5kssKIrYyTU/7LJmW8/0Spo+herAuEoZJMnNP2+rNuxO8Xp+EwwhO15C7HQ+27wj2bgRT
oW6CAD3a6YSi0CufbFM8XBNbpVZEoW3UWyzj+eMZ8UXi3864F6EBCEQXeUxEKyJnseRmIpF8rbTG
3Ewz5qrKsSxFrAlqXSqEiQSGG1BR/FIkfGUkr5Kl87jUpcmgnAI8Wu+sBwnRBzwcj9UczijsujLG
550TrXu5A8E5mCWL5tydbl6GLinwm40LZ24YK6xVfq0RIs7GQIJep1TnJvt0jlGs2fqRUG8DUV7g
pBD/KZ38XC3L63AKm0sNogdREz/yh4Avg2JXW8VITKrqn3iImkGKeSBC3jC+CT7zMxFYFym3fjw+
tTccdCtWo4XOQVqPknkqeH3tXcIRh5VRJcEmGvWPtSMRITtzEltf+xjxUOnqFAHoCQZuNTFaKK2I
+vQ3UUXJyFRBv8Sl19ciXEb5GxdW0wUfVufWDq0O7GjEOSjzypC/PEjeR/T50d3AH/hMLEZ3CtPP
H+YZNdkYeMCne6uVZEUlpp4XUrGbbw/LNJija4psUZIT9sfB+xDWXD5H7y4nwZ2dO48dJ7LPOkMl
erJwoqqkWu2/iUrmCPLiqDg9+ECYo49D0pAeo/ug2y32G3/rvExS0YvrTHTZGOWVC79UO5tOFocT
5ix8Z5IeMnarytf04KIHeiJlNzGmFbRi816qTr3Qks3eh+ySuilcK7/5LBJtg7mMQecXfraFoOgF
K3722GCFOC2QNqsnLQKxHE6NUVLy63KouJSqOUc3xCKqXV1dxTOI6e6i6iqePXmnHRdNV5WqMWVm
6VlIhHZXUFfJmDBD1opbTWbFUGleBHo0gAGdeJ5P5CnSifxLt//2UKdrDmaoSgBVvbaL0blqrTq1
a6awy5pe+cUaBOD4k6Q2oVsGkQ+L+H0cT50tbWIVpoX20FstS9hVdLL9MB+jZyrskGPtRlLJgpEp
Q3x4EUr8cd+Iz0ll0+Pi25yPKtfiGtIeKtcUN2lTDeQJbKDjZoGMZTTNEgLWsSusJDpxl3FFOXsk
n1OUxo3IoSBP+Zi7qAJHkpUiyC1rx7HnbLamsrM0ngUeClwVTVmeZB6hxx5AOt5i5vhjhfBJTW8F
X0q35weqQ8PsL6J605QVc9yjXW6MmU3aWClkzBNXd06HftN+FQiysp5ryEbCEeNFD/5F/y0fTSEl
+7kWlHC/x8ekxyHG4VX2CjLI2NMgmNXKO29b8uiNR1n1GVX1JC8r5d7VylgL2QHeHTfH2JvUXBaC
IJlNmR/4o6l0TT6wmqoUCttg7SLsowyb5BG3/ogumtgedrmoiZ7UclNYWf6wV5LTP+dQ6gjAjmrL
SKZLEFqKy+mNdT3NXDSb1OgRUOT7gCb+wRGQBstcUPVgJjUrsZi5mtREMsltUC5sQfaf1Ny9h6Ic
CR3j0yDjwMh84sTOz5qGyRR9QQOMfImXbFkdyJ7ydNWu7KZdHtfZBorRun8x1gfkRm6etC6i/VPQ
u13Nd3wFhH9aDeGwQO5CwJlcR8NGergR2SvtBR6ZuDpPu4jsVRuxkGXVn8pdhe61HFiNTTrnlFbF
61K4bIZ90nlsskAzt0A1V66bc5RzTscoo6ijc5R0ZHt9qGRH++wZdCpz6nANVCggZHK9hDcRF+1s
4zL3/PXQP9kZWIZ5hnXwhMdhVLliJ6B3gxKVL/XNLC6Mn4aaE/JdUMcH5wfKn82AdGAtXQew/wXq
4+nrE54zlzJolhf1K9MPUbw9ThRLqaJIE2u8Khfif+EMiK7PvcJcrPzBRpBOMtUmNdf6UJxRDOjw
m0xjvlE0NjFputc0c61jDIjiKl7WeFGuyFw1LWCmpG8FMcntkQ02wYU9ufmqnul16VrUp/hSAaqo
a9b+bOzdkIfmCbnUIMAY6DwaXuDFA6PGXcouLL/I9o+jRhuu4TINa6DEtjiEdMF/e9mmXjgm4AjS
EHaEmT3NBXfnlOJl3a6M3wTDo5hL54zR9dEoYIuIGPjpvAjTydoVnoOX20YE7lqzuc6V0+TLban7
qGtWuqXdtXGYuDEKjJjHryBZ0qEXiB+Xq7k+o2bHXwBuQ5AXlkNJlVTFF80FyEskZyWpaC4wKdel
aS6wjv8KLo21TOMWTkQ7HDb+/9nb3YEBXAfpXQCMxui+nuOxUPUQmtmUE4GeW9B10TStle/jfNb8
RFdUtcVF7+0m+7wk+5yz+/Pg7SFd0GG4V1pifntYaNORB9a0HgNafgUlrM5Cc0VHN2lJh8eFR0Zq
lmHR5IS3MfSjGGjcWXBFCs6eKYcrlUs5OKYfo/CeFKRehelo8Sp2tNd29SqzRqnuB72llGJ7TWMH
miiczie1En1AsbaS3eLBRE+eAb19PPrhbEfOYdACbBhyFOMcdfTx5OT10Tkcv36aB0DOrBvVh7Lr
WdhHZSwcwOQG7fnRqRrFSWri++Ya8aS0WZ+A8zGqBjFAR0YFQGtDnLE4QJCZZ5zGUX+mLpoyj2L5
ZlE2jGtoT3kzH4+lNXpUCq+tfZe70ofJ9UuKTHpf33EkWpZmJcRS/v4vXjDDkg19i4wYDANXcm4S
S/qkSyxyG3K9EmxNggvW+HOPvmDnOdT4w6KblPaiIcykjSP6aCcBugxxmLwYcTQ/QAQSSMXI9Fiq
dWlkeoy31UW+9e70Fh+Dx2Lh1Hbu8d6F00LnCghco56gYJfW3p16XKQmlz4rtist6spxjNugdKaP
VwNhmlftDsKv0CGMyF1GU1S8TkS1QlvxZMWBSzQbLGBH29aI7ziIN9dP/zWY77N6G7dzaOxKPULc
e240fR0i2P7/oVIkwun1fPAVXALBS4flVEu+9ouencIbplIHNYcE39DLpCFvuwhHxccwVhz57leN
fH3N7/dnrGZKa3+Jw+gtzMMp9NvDCalm4ktsULAcHFSloj2lDY6w/LHlz95G2psCNFafYdylqoFV
BrbzdVPKuwF30u4G0HTa055KkultYt9hMzqKo6hinNKwQ2kPzifpSXwcjP3PWhP7dVz2sV4v5cGH
tGdivzyN7kRUsvJOiwFAR2B0TAGpcTAIe0BzfR2zwB+PPxtBz6eZohK4K/vqVG4gcEwGsSxjzCiM
MQ2CoT8ebJPArV9ZsX3qYS26Ot01a4X+wgvrbsgWQPTz/H4Wz6fra3fD2kG/7+ExOWto5lmD7OM4
YjFNSAOW4BF6OvecloT32QnFzEXTqeczawOnXdP7+m5oLoAtan2OK3mYBqhyqEicXJ/uwz59nj5P
n6fP0+fp8/R5+jx9nj5Pn6fP0+fp8/R5+jx9nj5Pn6fP0+fp8/R5+jx9nj5Pn6fP0+fp8/R5+jx9
nj5Pn6fP0+fp8/R59PP/AwnVoVIAkAEA
__PHANTOM_QUIC_ARCHIVE__
  (
    cd "${APP_DIR}/src"
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${APP_DIR}/phantom-quic-server" ./cmd/server
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${APP_DIR}/phantom-quic-client" ./cmd/client
  )
  chmod +x "${APP_DIR}/phantom-quic-server" "${APP_DIR}/phantom-quic-client"
  echo -e "${GREEN}[OK] Built ${APP_DIR}/phantom-quic-server${NC}"
}

tune_kernel_and_firewall() {
  local port="$1"
  cat >/etc/sysctl.d/99-phantom-quic.conf <<'SYSCTL'
net.core.rmem_max=8388608
net.core.wmem_max=8388608
net.core.rmem_default=2097152
net.core.wmem_default=2097152
SYSCTL
  sysctl --system >/dev/null 2>&1 || true

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${port}/udp" >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${port}/udp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p udp --dport "${port}" -j ACCEPT 2>/dev/null || \
      iptables -I INPUT -p udp --dport "${port}" -j ACCEPT 2>/dev/null || true
  fi
}

write_systemd() {
  cat >"${SVC_FILE}" <<EOF
[Unit]
Description=Phantom-QUIC (HTTP/3 QUIC v1 Traffic Morphing) Tunnel Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${APP_DIR}/phantom-quic-server --config ${CONF_FILE}
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "${SVC_NAME}" >/dev/null 2>&1 || true
  systemctl restart "${SVC_NAME}"
}

install_cli() {
  cat >"${CLI_BIN}" <<'CLI_EOF'
#!/usr/bin/env bash
set -euo pipefail

CONF_FILE="/etc/phantom-quic/server.properties"
SVC_NAME="kk-phantom-quic"
APP_DIR="/opt/phantom-quic"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

read_prop() {
  local key="$1" def="$2"
  local val=""
  if [[ -f "$CONF_FILE" ]]; then
    val="$(grep -E "^${key}=" "$CONF_FILE" | tail -n1 | cut -d= -f2- | tr -d '\r' || true)"
  fi
  echo "${val:-$def}"
}

set_prop() {
  local key="$1" val="$2"
  if grep -qE "^${key}=" "$CONF_FILE" 2>/dev/null; then
    sed -i.bak "s|^${key}=.*|${key}=${val}|" "$CONF_FILE" && rm -f "${CONF_FILE}.bak"
  else
    echo "${key}=${val}" >> "$CONF_FILE"
  fi
}

open_udp_port() {
  local port="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${port}/udp" >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${port}/udp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT -p udp --dport "${port}" -j ACCEPT 2>/dev/null || \
      iptables -I INPUT -p udp --dport "${port}" -j ACCEPT 2>/dev/null || true
  fi
}

print_link() {
  local host port token sni cipher hb name json b64 link
  host="$(read_prop public_host "")"
  port="$(read_prop port "443")"
  token="$(read_prop token "")"
  sni="$(read_prop sni "trueapp-insufficient.true.th")"
  cipher="$(read_prop cipher "chacha20")"
  hb="$(read_prop heartbeat_sec "10")"
  name="Phantom-QUIC ${host}"

  json="$(printf '{"v":1,"proto":"phantom-quic","host":"%s","port":%s,"token":"%s","sni":"%s","cipher":"%s","heartbeat":%s,"name":"%s"}' \
    "$host" "$port" "$token" "$sni" "$cipher" "$hb" "$name")"
  b64="$(printf '%s' "$json" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')"
  link="kkquic://${b64}"

  echo ""
  echo -e "${CYAN}=================================================================${NC}"
  echo -e "${BOLD}${GREEN}  PHANTOM-QUIC (HTTP/3 QUIC v1) — SERVER CONFIGURATION${NC}"
  echo -e "${CYAN}=================================================================${NC}"
  echo -e "  Host / IP  : ${BOLD}${host}${NC}"
  echo -e "  UDP Port   : ${BOLD}${port}${NC}"
  echo -e "  SNI Spoof  : ${BOLD}${sni}${NC}"
  echo -e "  Cipher     : ${BOLD}${cipher}${NC} (ChaCha20-Poly1305 / AES-256-GCM)"
  echo -e "  Heartbeat  : ${BOLD}${hb}s${NC} (jittered +/- 30%)"
  echo -e "  Auth Token : ${BOLD}${token}${NC}"
  echo -e "${CYAN}-----------------------------------------------------------------${NC}"
  echo -e "${YELLOW}  ONE-CLICK ADMIN IMPORT STRING (Copy & Paste into Admin App):${NC}"
  echo ""
  echo -e "${GREEN}${link}${NC}"
  echo ""
  echo -e "${CYAN}=================================================================${NC}"
}

case "${1:-menu}" in
  link) print_link; exit 0 ;;
  status) systemctl status "$SVC_NAME" --no-pager; exit 0 ;;
  logs) journalctl -u "$SVC_NAME" -n 60 --no-pager; exit 0 ;;
  restart) systemctl restart "$SVC_NAME"; echo -e "${GREEN}Restarted ${SVC_NAME}${NC}"; exit 0 ;;
esac

while true; do
  clear 2>/dev/null || true
  cur_host="$(read_prop public_host "")"
  cur_port="$(read_prop port "443")"
  cur_sni="$(read_prop sni "trueapp-insufficient.true.th")"
  cur_cipher="$(read_prop cipher "chacha20")"
  cur_hb="$(read_prop heartbeat_sec "10")"
  svc_state="$(systemctl is-active "$SVC_NAME" 2>/dev/null || echo inactive)"

  echo -e "${CYAN}=================================================${NC}"
  echo -e "${BOLD}   PHANTOM-QUIC VPS MANAGER (${svc_state})${NC}"
  echo -e "${CYAN}=================================================${NC}"
  echo -e "  Host: ${GREEN}${cur_host}${NC}  |  UDP Port: ${GREEN}${cur_port}${NC}"
  echo -e "  SNI : ${GREEN}${cur_sni}${NC}  |  Cipher: ${GREEN}${cur_cipher}${NC}"
  echo -e "${CYAN}-------------------------------------------------${NC}"
  echo "  1) Change Custom Host / IP"
  echo "  2) Change Custom UDP Port"
  echo "  3) Change Spoofed SNI"
  echo "  4) Switch Cipher (chacha20 / aesgcm)"
  echo "  5) Rotate Auth Token"
  echo "  6) Show One-Click Admin Import Link (kkquic://)"
  echo "  7) View Service Status & Logs"
  echo "  8) Restart Phantom-QUIC Server"
  echo "  9) Uninstall Phantom-QUIC"
  echo "  0) Exit"
  echo -e "${CYAN}=================================================${NC}"
  read -rp "Select option [0-9]: " choice
  case "$choice" in
    1)
      read -rp "Enter new Host/Domain/IP [${cur_host}]: " nh
      if [[ -n "$nh" ]]; then
        set_prop public_host "$nh"
        print_link
      fi
      read -rp "Press Enter..." _
      ;;
    2)
      read -rp "Enter new UDP Port [${cur_port}]: " np
      if [[ "$np" =~ ^[0-9]+$ ]] && (( np >= 1 && np <= 65535 )); then
        set_prop port "$np"
        set_prop listen ":${np}"
        open_udp_port "$np"
        systemctl restart "$SVC_NAME"
        print_link
      else
        echo -e "${RED}Invalid port${NC}"
      fi
      read -rp "Press Enter..." _
      ;;
    3)
      echo "  Presets: 1) trueapp-insufficient.true.th   2) www.google.com   3) Custom"
      read -rp "Choose [1-3]: " sp
      ns=""
      case "$sp" in
        1) ns="trueapp-insufficient.true.th" ;;
        2) ns="www.google.com" ;;
        *) read -rp "Custom SNI: " ns ;;
      esac
      if [[ -n "$ns" ]]; then
        set_prop sni "$ns"
        print_link
      fi
      read -rp "Press Enter..." _
      ;;
    4)
      if [[ "$cur_cipher" == "chacha20" ]]; then nc="aesgcm"; else nc="chacha20"; fi
      set_prop cipher "$nc"
      echo -e "${GREEN}Default link cipher switched to: ${nc}${NC}"
      print_link
      read -rp "Press Enter..." _
      ;;
    5)
      nt="$(openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
      set_prop token "$nt"
      systemctl restart "$SVC_NAME"
      echo -e "${GREEN}Rotated Auth Token & restarted server.${NC}"
      print_link
      read -rp "Press Enter..." _
      ;;
    6)
      print_link
      read -rp "Press Enter..." _
      ;;
    7)
      systemctl status "$SVC_NAME" --no-pager || true
      echo "--- Recent Logs ---"
      journalctl -u "$SVC_NAME" -n 25 --no-pager || true
      read -rp "Press Enter..." _
      ;;
    8)
      systemctl restart "$SVC_NAME"
      echo -e "${GREEN}Server restarted.${NC}"
      read -rp "Press Enter..." _
      ;;
    9)
      read -rp "Uninstall Phantom-QUIC? (y/N): " yn
      if [[ "$yn" =~ ^[Yy]$ ]]; then
        systemctl disable --now "$SVC_NAME" >/dev/null 2>&1 || true
        rm -f "/etc/systemd/system/${SVC_NAME}.service" "/etc/sysctl.d/99-phantom-quic.conf" "/usr/local/bin/kk-quic"
        rm -rf "$APP_DIR" "/etc/phantom-quic"
        systemctl daemon-reload
        echo -e "${GREEN}Phantom-QUIC uninstalled.${NC}"
        exit 0
      fi
      ;;
    0) exit 0 ;;
  esac
done
CLI_EOF
  chmod +x "${CLI_BIN}"
}

main() {
  echo -e "${CYAN}${BOLD}====================================================${NC}"
  echo -e "${CYAN}${BOLD}   Phantom-QUIC (HTTP/3 QUIC v1) VPS Installer${NC}"
  echo -e "${CYAN}${BOLD}====================================================${NC}"

  local def_ip def_port def_sni def_cipher def_token def_hb
  def_ip="${HOST_ARG:-$(detect_ip)}"
  def_port="${PORT_ARG:-443}"
  def_sni="${SNI_ARG:-trueapp-insufficient.true.th}"
  def_cipher="${CIPHER_ARG:-chacha20}"
  def_hb="${HB_ARG:-10}"
  def_token="${TOKEN_ARG:-$(openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')}"

  if [[ "$NON_INTERACTIVE" -eq 0 && -t 0 ]]; then
    read -rp "Public Host / IP [${def_ip}]: " in_ip
    def_ip="${in_ip:-$def_ip}"
    read -rp "UDP Listen Port [${def_port}]: " in_port
    def_port="${in_port:-$def_port}"
    read -rp "Default Spoofed SNI [${def_sni}]: " in_sni
    def_sni="${in_sni:-$def_sni}"
    read -rp "Default AEAD Cipher (chacha20/aesgcm) [${def_cipher}]: " in_cipher
    def_cipher="${in_cipher:-$def_cipher}"
    read -rp "Pre-Shared Auth Token [auto-generated]: " in_tok
    def_token="${in_tok:-$def_token}"
  fi

  ensure_go
  extract_and_build

  cat >"${CONF_FILE}" <<EOF
# Phantom-QUIC Server Configuration
public_host=${def_ip}
listen=:${def_port}
port=${def_port}
token=${def_token}
sni=${def_sni}
cipher=${def_cipher}
heartbeat_sec=${def_hb}
rotate_sec=120
max_sessions=2048
EOF
  chmod 600 "${CONF_FILE}"

  tune_kernel_and_firewall "${def_port}"
  write_systemd
  install_cli

  echo -e "${GREEN}[OK] Phantom-QUIC service '${SVC_NAME}' is running on UDP :${def_port}!${NC}"
  echo -e "${CYAN}Run 'kk-quic' anytime to change Host/Port/SNI/Cipher or view your link.${NC}"
  "${CLI_BIN}" link
}

main "$@"
