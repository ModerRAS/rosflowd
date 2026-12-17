# rosflowd v2 — RouterOS 7.23.5 setup TEMPLATE (Traffic Flow + main-table /32 policy).
# Review every line, edit the :local values, then run/import manually.
# This script is intentionally narrow: it only configures Traffic Flow export.
# It does NOT change default routes, NAT, Firewall rules, or existing routes.
#
# REQUIRED CHECKS BEFORE ENABLING rosflowd WRITES:
#   1. /ip/route print where dst-address=0.0.0.0/0
#      Unlisted traffic must use ONLY WAN O as the main default route.
#      Disable add-default-route on WAN F or give F's default route a larger distance.
#      Do NOT leave two equal-distance default routes (they become ECMP).
#   2. WAN F must be reachable through its gateway/interface, and NAT must
#      masquerade traffic leaving WAN F. Example (only if not already covered):
#        /ip/firewall/nat add chain=srcnat out-interface=pppoe-outF action=masquerade comment="rosflowd: F masquerade"
#   3. rosflowd's route manager adds/removes only routes in routing-table=main
#      with exact comment "rosflowd:elephant:v1" and gateway=fast_gateway,
#      with distance=control.route_distance (default 10, configurable 1..255).
#      It never touches other routes or the default route.
#   4. Create a least-privilege REST API user over HTTPS (www-ssl). Put its
#      password in the 0600 Linux config's router.password (or only in the
#      service's ROSFLOW_ROUTER_PASSWORD env var for router.password_env).
#      RouterOS policy names vary slightly by release; verify the user can
#      GET/PUT/DELETE /rest/ip/route and cannot log in insecurely from WAN.
#      Example (choose a strong password outside this file):
#        /user group add name=rosflowd policy=read,write,rest-api
#        /user add name=rosflowd group=rosflowd password="<STRONG-PASSWORD>"
#        /ip service set www-ssl disabled=no certificate=<existing-cert> address=<controller-ip>/32
#
# Edit these values:
:local controllerIp    "192.168.88.10"       # Linux host running rosflowd
:local routerSourceIp  "192.168.88.1"        # optional source IP for exported UDP packets
:local wanInterfaces   "wanO,wanF"           # actual WAN interface names (NOT an interface-list name)
# ---------------------------------------------------------------------------

# Passive, unsampled IPFIX export of WAN traffic only.
# packet-sampling MUST stay off: rosflowd uses exported octetDeltaCount as real bytes.
# 15s active / 10s inactive: short enough for low-frequency control, not a tight loop.
# Be sure /ip traffic-flow target has exactly one entry for this controller.
/ip traffic-flow set enabled=yes interfaces=$wanInterfaces cache-entries=16k active-flow-timeout=15s inactive-flow-timeout=10s packet-sampling=no
/ip traffic-flow target add dst-address=$controllerIp src-address=$routerSourceIp port=2055 version=IPFIX comment="rosflowd"

# Verify on the router:
#   /ip traffic-flow print
#   /ip traffic-flow target print
#   /ip route print where dst-address=0.0.0.0/0
#   /ip firewall nat print where action=masquerade
# On Linux verify the flow records arrive and /status shows:
#   telemetry.healthy=true, per-IP window_bytes/efficiency, pid.c_f_est.
# Run with dry_run=true first; compare one known download and one known
# multi-connection target before setting dry_run=false.
