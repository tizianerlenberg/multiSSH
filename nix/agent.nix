# NixOS module for the multiSSH agent.
#
# Everything the installer would write to /var/lib/multissh-agent is declared
# here instead. Only the host key is secret, and it is named by a path string
# so it never enters the Nix store (see docs/operations.md, "NixOS").
{
  config,
  lib,
  pkgs,
  multisshPackages,
  ...
}:

let
  cfg = config.services.multissh-agent;
  inherit (lib) mkOption types;

  stateDir = "/var/lib/multissh-agent";

  # Public material only. These are world-readable in the store, which is no
  # different from where the installer leaves them.
  caFile = pkgs.writeText "multissh-proxy_ca.pub" (lib.removeSuffix "\n" cfg.caPublicKey + "\n");
  certFile = pkgs.writeText "multissh-agent_host_key-cert.pub" (
    lib.removeSuffix "\n" cfg.certificate + "\n"
  );
  keysFile = pkgs.writeText "multissh-agent_authorized_keys" (
    lib.concatMapStrings (k: k + "\n") cfg.authorizedKeys
  );

  args = [
    "-proxy"
    (lib.concatStringsSep "," cfg.proxies)
    "-host-key"
    cfg.hostKeyFile
    "-cert"
    certFile
    "-ca"
    caFile
    "-authorized-keys"
    keysFile
    "-allow-tcp-forwarding=${lib.boolToString cfg.allowTcpForwarding}"
    # The store is read-only and Nix owns the binary: a signed update could
    # not replace it, and a newer agent arrives with the next system build.
    "-self-update=false"
  ]
  ++ lib.optionals (cfg.proxyHost != null) [
    "-proxy-host"
    cfg.proxyHost
  ]
  ++ cfg.extraArgs;

  isStorePath = p: lib.hasPrefix "${builtins.storeDir}/" p;
in
{
  options.services.multissh-agent = {
    enable = lib.mkEnableOption "the multiSSH agent";

    package = mkOption {
      type = types.package;
      default = multisshPackages.agent;
      defaultText = lib.literalMD "the agent package of the multiSSH flake";
      description = "The agent package.";
    };

    proxies = mkOption {
      type = types.nonEmptyListOf types.str;
      example = [ "wss://multissh.example.com/agent" ];
      description = ''
        Agent WebSocket URL of every proxy. The agent holds a connection to
        all of them at once; one certificate is valid at each.
      '';
    };

    proxyHost = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Override the HTTP Host header (use when DNS is unavailable).";
    };

    caPublicKey = mkOption {
      type = types.str;
      example = "ssh-ed25519 AAAA...";
      description = ''
        The proxy's certificate authority public key (`multissh-proxy -show-ca`).
        The agent accepts only proxies whose host certificate it signed.
      '';
    };

    certificate = mkOption {
      type = types.str;
      example = lib.literalExpression "builtins.readFile ./hosts/laptop/agent_host_key-cert.pub";
      description = ''
        The certificate on this machine's host key, issued once on the
        workstation with `multissh-proxy -sign agent_host_key.pub -sign-label <name>`.
        It is public and does not expire by default.
      '';
    };

    hostKeyFile = mkOption {
      # A string, not a path: a path literal would be copied into the
      # world-readable store at evaluation time.
      type = types.str;
      example = "/run/secrets/multissh-agent-host-key";
      description = ''
        Path to the host key (an OpenSSH private key), for example a sops-nix
        secret. It must be readable by {option}`services.multissh-agent.user`.
        Give it as a string: a Nix path literal would copy the key into the
        world-readable store. If the file is missing the agent creates a new
        key there, which the certificate then does not match.
      '';
    };

    authorizedKeys = mkOption {
      type = types.nonEmptyListOf types.str;
      description = ''
        Keys allowed to log in to this machine through the agent. A session
        runs as {option}`services.multissh-agent.user`. `deploy/authorize.sh`
        cannot change this set; edit it here.
      '';
    };

    allowTcpForwarding = mkOption {
      type = types.bool;
      default = true;
      description = "Allow authenticated users to forward TCP connections from this machine.";
    };

    user = mkOption {
      type = types.str;
      default = "root";
      description = ''
        Account the agent, and so every session, runs as. root, as with the
        installer's system-wide install: the agent is the way in when sshd is
        broken. Any other name is created as a system user.
      '';
    };

    shell = mkOption {
      type = types.str;
      default = "/run/current-system/sw/bin/bash";
      description = "Login shell for sessions (the agent's SHELL).";
    };

    sandbox = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Run the agent under systemd's sandboxing (read-only system, no new
        privileges, private /tmp and devices, no kernel tunables). Sessions
        inherit it, so a login can then inspect and forward but not repair
        the machine, nor use sudo. Off by default because repairing is what
        the agent is for.
      '';
    };

    extraArgs = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "-handshake-timeout=2m" ];
      description = "Further agent flags.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !isStorePath cfg.hostKeyFile;
        message = "services.multissh-agent.hostKeyFile is in the Nix store, which is world-readable. Point it at a secret outside the store.";
      }
    ];

    users.users = lib.mkIf (cfg.user != "root") {
      ${cfg.user} = {
        isSystemUser = true;
        group = cfg.user;
        home = stateDir;
        shell = cfg.shell;
      };
    };
    users.groups = lib.mkIf (cfg.user != "root") { ${cfg.user} = { }; };

    systemd.services.multissh-agent = {
      description = "multiSSH agent";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];

      # Sessions run with the agent's environment. The unit's default PATH
      # holds only a handful of tools; a login wants the system's, and the
      # setuid wrappers (sudo) first.
      path = [
        "/run/wrappers"
        "/run/current-system/sw"
      ];
      environment = {
        SHELL = cfg.shell;
        HOME = config.users.users.${cfg.user}.home;
        USER = cfg.user;
      };

      # A changed agent is restarted, not stopped and later started, so the
      # machine is unreachable as briefly as possible. The restart closes open
      # sessions; nixos-rebuild runs the switch itself in a unit of its own, so
      # a rebuild started over the agent still completes.
      stopIfChanged = false;

      serviceConfig = {
        ExecStart = lib.escapeShellArgs ([ (lib.getExe cfg.package) ] ++ args);
        User = cfg.user;
        Group = if cfg.user == "root" then "root" else cfg.user;
        WorkingDirectory = stateDir;
        StateDirectory = "multissh-agent";
        StateDirectoryMode = "0700";
        Restart = "always";
        RestartSec = 5;
        LimitNOFILE = 65535;
        # As for sshd: stopping the agent ends the agent, not what a session
        # started in the background.
        KillMode = "process";
      }
      // lib.optionalAttrs cfg.sandbox {
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        RestrictRealtime = true;
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
      };
    };
  };
}
