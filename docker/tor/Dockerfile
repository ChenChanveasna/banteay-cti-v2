# Tor SOCKS proxy for the dark-web search (ADR 0045, ADR 0050).
#
# Built here from Alpine's own `tor` package instead of a third-party image: the image used before
# (dperson/torproxy) stopped being updated at Tor 0.4.3.5, and the Tor network later refused that version
# ("missing protocols ... Desc=3 Microdesc=3"), so the container restarted in a loop. Rebuilding this image
# (`docker compose build tor`) picks up Alpine's current Tor; bump the Alpine tag when it goes out of support.
FROM alpine:3.22

RUN apk add --no-cache tor curl
COPY torrc /etc/tor/torrc

# Alpine's package creates the unprivileged `tor` user; the data directory must be its own and mode 700.
RUN mkdir -p /var/lib/tor && chown tor:tor /var/lib/tor && chmod 700 /var/lib/tor
USER tor

EXPOSE 9050
# Healthy only when a request really leaves through Tor (not just when the port is open).
HEALTHCHECK --interval=30s --timeout=20s --start-period=60s --retries=5 \
  CMD curl -sf --max-time 15 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip | grep -q '"IsTor":true'

ENTRYPOINT ["tor", "-f", "/etc/tor/torrc"]
