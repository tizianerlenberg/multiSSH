# NixOS module for the multiSSH proxy.
#
# The flags install-proxy.sh leaves in a hand-edited unit are options here.
# Options left at null are not passed, so the proxy's own default applies.
# Secret keys are named by path strings and never enter the Nix store (see
# docs/operations.md, "NixOS").
{
  config,
  lib,
  pkgs,
  multisshPackages,
  ...
}:

let
  cfg = config.services.multissh-proxy;
  inherit (lib) mkOption types;

  stateDir = "/var/lib/multissh";
  user = "multissh";

  lines = list: lib.concatMapStrings (l: l + "\n") list;
  declaredUsers = cfg.authorizedKeys != null;
  declaredRevoked = cfg.revokedKeys != null;

  # Declared lists reach the proxy as copies in its state directory, under
  # paths that never change. A path that changed would change the unit, and
  # nixos-rebuild would restart the proxy, costing every agent its connection,
  # where a reload costs nobody anything. The copy is made afresh: the proxy
  # notices a changed revocation list by its size and modification time, and
  # every file in the store has the same modification time.
  etcDir = "multissh-proxy";
  declaredDir = "${stateDir}/declared";
  usersSource = pkgs.writeText "multissh-users_authorized_keys" (
    "# Declared in NixOS (services.multissh-proxy.authorizedKeys); edits here are overwritten.\n"
    + lines (lib.optionals declaredUsers cfg.authorizedKeys)
  );
  revokedSource = pkgs.writeText "multissh-revoked_keys" (
    "# Declared in NixOS (services.multissh-proxy.revokedKeys); edits here are overwritten.\n"
    + lines (lib.optionals declaredRevoked cfg.revokedKeys)
  );

  # Depends only on which lists are declared, never on their contents, so it
  # too stays the same store path when a key is added.
  prepare = pkgs.writeShellScript "multissh-proxy-prepare" ''
    set -eu
    cd ${stateDir}
    place() {
        cp "/etc/${etcDir}/$1" "${declaredDir}/.$1.tmp"
        chmod 0640 "${declaredDir}/.$1.tmp"
        mv -f "${declaredDir}/.$1.tmp" "${declaredDir}/$1"
    }
    mkdir -p ${declaredDir}
    ${
      if declaredUsers then
        "place users_authorized_keys"
      else
        # The proxy refuses to start without a users file. Empty means nobody
        # can log in yet, while agents can already connect.
        "[ -e users_authorized_keys ] || : > users_authorized_keys"
    }
    ${lib.optionalString declaredRevoked ''
      (
          umask 077
          exec 9>>"${declaredDir}/revoked_keys.lock"
          ${pkgs.util-linux}/bin/flock -x 9
          place revoked_keys
      )
    ''}
  '';

  flag = name: value: lib.optionals (value != null) [ "-${name}=${toString value}" ];

  args = [
    "-user-addr=${cfg.userAddr}"
    "-agent-addr=${cfg.agentAddr}"
    "-dist=${cfg.dist}"
  ]
  ++ flag "agent-ws-path" cfg.agentWsPath
  ++ flag "public-url" cfg.publicUrl
  ++ flag "ssh-host" cfg.sshHost
  ++ flag "host-key" cfg.hostKeyFile
  ++ (
    if cfg.caPublicKey != null then
      [
        "-ca=${pkgs.writeText "multissh-proxy_ca.pub" (lib.removeSuffix "\n" cfg.caPublicKey + "\n")}"
        "-host-cert=${
          pkgs.writeText "multissh-proxy_host_key-cert.pub" (lib.removeSuffix "\n" cfg.hostCertificate + "\n")
        }"
      ]
    else
      flag "ca-key" cfg.caKeyFile
  )
  ++ lib.optional declaredUsers "-users=${declaredDir}/users_authorized_keys"
  ++ lib.optional declaredRevoked "-revoked=${declaredDir}/revoked_keys"
  ++ flag "passwords" cfg.enrol.passwordsFile
  ++ lib.optional (!cfg.enrol.enable) "-disable-enrol"
  ++ flag "enrol-validity" cfg.enrol.validity
  ++ flag "enrol-concurrency" cfg.enrol.concurrency
  ++ flag "stale-after" cfg.staleAfter
  ++ flag "max-user-connections" cfg.maxUserConnections
  ++ flag "max-agent-connections" cfg.maxAgentConnections
  ++ flag "min-agent-protocol" cfg.minAgentProtocol
  ++ flag "trusted-proxies" (
    if cfg.trustedProxies == null then null else lib.concatStringsSep "," cfg.trustedProxies
  )
  ++ cfg.extraArgs;

  isStorePath = p: p != null && lib.hasPrefix "${builtins.storeDir}/" p;
  optStr =
    description:
    mkOption {
      type = types.nullOr types.str;
      default = null;
      inherit description;
    };
  optInt =
    description:
    mkOption {
      type = types.nullOr types.int;
      default = null;
      inherit description;
    };
in
{
  options.services.multissh-proxy = {
    enable = lib.mkEnableOption "the multiSSH proxy";

    package = mkOption {
      type = types.package;
      default = multisshPackages.proxy;
      defaultText = lib.literalMD "the proxy package of the multiSSH flake";
      description = "The proxy package. Also put on the system path, for the management flags.";
    };

    userAddr = mkOption {
      type = types.str;
      default = ":2022";
      description = ''
        Listen address for ssh clients (`-user-addr`). The unit grants
        CAP_NET_BIND_SERVICE, so a port below 1024 works too. The firewall is
        left to you.
      '';
    };

    agentAddr = mkOption {
      type = types.str;
      default = "127.0.0.1:8080";
      description = "WebSocket listen address for agents (`-agent-addr`); front it with a TLS reverse proxy.";
    };

    agentWsPath = optStr "WebSocket path (`-agent-ws-path`); the proxy's default is /agent.";

    publicUrl = optStr ''
      How targets reach this proxy, e.g. https://multissh.example.com
      (`-public-url`). Enables the installer and enrolment.
    '';

    sshHost = optStr ''
      How users reach the ssh listener, e.g. `proxy.example.com -p 2022`
      (`-ssh-host`), shown on the landing page, in the listing and by `ssh proxy find|config`.
    '';

    dist = mkOption {
      type = types.str;
      default = "${stateDir}/dist";
      description = ''
        Directory of agent builds named `<os>-<arch>` and of signed releases
        (`-dist`). `deploy/release.sh` uploads into it, so it stays mutable.
      '';
    };

    hostKeyFile = optStr ''
      The proxy's host key (`-host-key`), e.g. a sops-nix secret readable by
      the `multissh` user. A string, never a path literal, which would copy the
      key into the world-readable store. Unset, the proxy creates one in
      ${stateDir}.
    '';

    caKeyFile = optStr ''
      The certificate authority's PRIVATE key (`-ca-key`), e.g. a sops-nix
      secret readable by the `multissh` user. A string, never a path literal.
      Unset, the proxy creates one in ${stateDir}. Ignored on a standby.
    '';

    caPublicKey = optStr ''
      The authority's public key. Set, this proxy runs as a verify-only
      standby (`-ca`) and needs {option}`services.multissh-proxy.hostCertificate`.
    '';

    hostCertificate = optStr ''
      A standby's host certificate, issued on the primary with
      `-sign-proxy-host` (`-host-cert`). Public.
    '';

    authorizedKeys = mkOption {
      type = types.nullOr (types.listOf types.str);
      default = null;
      description = ''
        Users' public keys (`-users`), and the keys enrolment hands to new
        machines. Changes are applied with a reload, which disconnects nobody.
        Unset, the proxy reads ${stateDir}/users_authorized_keys, which stays
        yours to edit.
      '';
    };

    revokedKeys = mkOption {
      type = types.nullOr (types.listOf types.str);
      default = null;
      example = [ "SHA256:... laptop, lost 2026-11-01" ];
      description = ''
        Barred agent host key fingerprints, one `SHA256:... note` per entry
        (`-revoked`). The proxy picks a change up within 30 seconds and drops
        connected agents it bars. Declared, this list is the only one: a
        `multissh-proxy -revoke` on the machine writes to a file the proxy
        no longer reads. Unset, the proxy uses ${stateDir}/revoked_keys,
        managed with `-revoke`. Either way, it is not advisory: back it up.
      '';
    };

    enrol = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Serve `/enroll`. Off (`-disable-enrol`), machines are added only with
          `-sign` on the workstation; installed ones still update.
        '';
      };
      passwordsFile = optStr ''
        Enrolment passwords, argon2id hashed (`-passwords`). Managed with
        `-add-password`; the proxy's default is ${stateDir}/enrol_passwords.json.
      '';
      validity = optStr "Lifetime of issued certificates, e.g. `8760h` (`-enrol-validity`); the default never expires.";
      concurrency = optInt "Password checks run at once (`-enrol-concurrency`); the default fits them to memory.";
    };

    staleAfter = optStr "Flag targets not seen for this long, e.g. `720h` (`-stale-after`).";
    maxUserConnections = optInt "Connections in flight on the user listener (`-max-user-connections`); 0 is unlimited.";
    maxAgentConnections = optInt "Connections in flight on the agent listener (`-max-agent-connections`); 0 is unlimited.";
    minAgentProtocol = optInt "Refuse agents older than this protocol version (`-min-agent-protocol`).";

    trustedProxies = mkOption {
      type = types.nullOr (types.listOf types.str);
      default = null;
      example = [
        "127.0.0.0/8"
        "::1/128"
      ];
      description = "CIDRs whose X-Forwarded-For is trusted for rate limiting (`-trusted-proxies`).";
    };

    extraArgs = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Further proxy flags.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !isStorePath cfg.hostKeyFile && !isStorePath cfg.caKeyFile;
        message = "services.multissh-proxy: hostKeyFile and caKeyFile must not be in the Nix store, which is world-readable. Point them at secrets outside the store.";
      }
      {
        assertion = cfg.caPublicKey == null || cfg.hostCertificate != null;
        message = "services.multissh-proxy: a standby (caPublicKey set) needs hostCertificate.";
      }
      {
        assertion = cfg.caPublicKey == null || cfg.caKeyFile == null;
        message = "services.multissh-proxy: set caKeyFile (primary) or caPublicKey (standby), not both.";
      }
    ];

    environment.systemPackages = [ cfg.package ];

    users.users.${user} = {
      isSystemUser = true;
      group = user;
      home = stateDir;
    };
    users.groups.${user} = { };

    environment.etc =
      lib.optionalAttrs declaredUsers { "${etcDir}/users_authorized_keys".source = usersSource; }
      // lib.optionalAttrs declaredRevoked { "${etcDir}/revoked_keys".source = revokedSource; };

    systemd.services.multissh-proxy = {
      description = "multiSSH proxy";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];

      # A change to a declared list reloads instead of restarting.
      reloadTriggers =
        lib.optional declaredUsers usersSource ++ lib.optional declaredRevoked revokedSource;

      serviceConfig = {
        ExecStartPre = prepare;
        ExecStart = lib.escapeShellArgs ([ (lib.getExe cfg.package) ] ++ args);
        # SIGHUP re-reads the agent builds, users and passwords in place, so
        # none of that costs an agent its connection.
        ExecReload = [
          prepare
          "${pkgs.coreutils}/bin/kill -HUP $MAINPID"
        ];
        User = user;
        Group = user;
        WorkingDirectory = stateDir;
        StateDirectory = "multissh multissh/dist";
        StateDirectoryMode = "0700";
        Restart = "always";
        RestartSec = 5;

        # Each agent is one file descriptor.
        LimitNOFILE = 65535;

        AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectProc = "invisible";
        # Not ProcSubset=pid: enrolment sizes its password checks from
        # /proc/meminfo.
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RemoveIPC = true;
        UMask = "0077";
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
      };
    };
  };
}
