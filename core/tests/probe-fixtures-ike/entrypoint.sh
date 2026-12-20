#!/bin/sh
# Env: PROPOSALS (IKEv2 proposal list), V1 (optional IKEv1 proposal list: adds a version=1 connection),
#      COOKIE=1 (demand a COOKIE once a half-open IKE_SA exists). The PSK is a fixed fixture value; the probe never authenticates.
set -e
v1=""
[ -n "$V1" ] && v1="probe1 {
    version = 1
    local_addrs = %any
    remote_addrs = %any
    proposals = $V1
    local {
      auth = psk
      id = responder
    }
    remote {
      auth = psk
    }
    children {
      c {
        esp_proposals = aes256-sha256
      }
    }
  }"
cat > /etc/swanctl/conf.d/probe.conf <<CONF
connections {
  probe {
    version = 2
    local_addrs = %any
    remote_addrs = %any
    proposals = $PROPOSALS
    local {
      auth = psk
      id = responder
    }
    remote {
      auth = psk
    }
    children {
      c {
        esp_proposals = aes256gcm16
      }
    }
  }
  $v1
}
secrets {
  ike-fixture {
    secret = fixture-only-not-a-secret
  }
}
CONF
cat > /etc/strongswan.d/probe.conf <<CONF
charon {
  $( [ "$COOKIE" = 1 ] && echo "cookie_threshold = 1" )
  filelog {
    stderr {
      default = 1
      ike = 2
      enc = 1
    }
  }
}
CONF
/usr/lib/strongswan/charon &
pid=$!
sleep 2
swanctl --load-all >&2
wait "$pid"
rc=$?
echo "charon exited rc=$rc" >&2
exit "$rc"
