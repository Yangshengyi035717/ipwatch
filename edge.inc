# IPWatch: check only root-owned exact-IP markers. No reload is needed on policy changes.
set $ipwatch_record 0;
if (-f /var/lib/ipwatch-edge/$remote_addr) {
    set $ipwatch_record 1;
    return 403 "Forbidden\n";
}
access_log /var/log/ipwatch-edge.log ipwatch_edge if=$ipwatch_record;
access_log /var/log/ipwatch-trust.log ipwatch_trust;
