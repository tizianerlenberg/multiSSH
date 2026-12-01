# NixOS VM test: a proxy and an agent, configured only through the modules,
# and a login through the proxy to the agent.
#
# The agent is enrolled offline the way the docs describe, with -sign, at
# build time. These keys are test fixtures and live in the store; the test
# copies them out to /run so the modules' guard against secrets in the store
# is exercised exactly as on a real machine.
{ self, pkgs }:

let
  agentPkg = self.packages.${pkgs.stdenv.hostPlatform.system}.agent;
  goarch = pkgs.stdenv.hostPlatform.go.GOARCH;

  # A clean checkout is stamped with its commit; any other must not match.
  expectedState =
    if self ? rev then "current (nix, ${builtins.substring 0 12 self.rev})" else "OUTDATED";

  proxyPkg = self.packages.${pkgs.stdenv.hostPlatform.system}.proxy;

  keys = pkgs.runCommand "multissh-test-keys" { nativeBuildInputs = [ pkgs.openssh ]; } ''
    mkdir -p $out
    cd $out
    ssh-keygen -q -t ed25519 -N "" -C ca -f proxy_ca_key
    ssh-keygen -q -t ed25519 -N "" -C agent -f agent_host_key
    ssh-keygen -q -t ed25519 -N "" -C operator -f operator_key
    # -sign writes agent_host_key-cert.pub beside the key, plus advisory
    # state in the working directory that this test has no use for.
    (cd "$(mktemp -d)" && ${proxyPkg}/bin/multissh-proxy -ca-key $out/proxy_ca_key \
        -sign $out/agent_host_key.pub -sign-label testbox)
    test -s agent_host_key-cert.pub
  '';

  # Copied, not linked, and owned by the service account, as sops-nix would.
  secret = path: owner: [
    "C ${path} - - - - ${keys}/${baseNameOf path}"
    "z ${path} 0600 ${owner} ${owner} -"
  ];
in
{
  name = "multissh";

  nodes.proxy =
    { ... }:
    {
      imports = [ self.nixosModules.proxy ];
      services.multissh-proxy = {
        enable = true;
        userAddr = "0.0.0.0:2022";
        agentAddr = "0.0.0.0:8080";
        publicUrl = "http://proxy:8080";
        caKeyFile = "/run/multissh-test/proxy_ca_key";
        authorizedKeys = [ (builtins.readFile "${keys}/operator_key.pub") ];
        revokedKeys = [ ];
        enrol.enable = false;
      };
      environment.systemPackages = [ pkgs.curl ];
      networking.firewall.allowedTCPPorts = [
        2022
        8080
      ];

      systemd.tmpfiles.rules = [
        "d /run/multissh-test 0755 root root -"
        "d /root/.ssh 0700 root root -"
        "C /root/.ssh/id_ed25519 - - - - ${keys}/operator_key"
        "z /root/.ssh/id_ed25519 0600 root root -"
      ]
      ++ secret "/run/multissh-test/proxy_ca_key" "multissh";

      # The proxy is the operator's workstation here too.
      programs.ssh.extraConfig = ''
        StrictHostKeyChecking no
        UserKnownHostsFile /dev/null
        LogLevel ERROR
      '';
    };

  nodes.agent =
    { ... }:
    {
      imports = [ self.nixosModules.agent ];
      services.multissh-agent = {
        enable = true;
        proxies = [ "ws://proxy:8080/agent" ];
        caPublicKey = builtins.readFile "${keys}/proxy_ca_key.pub";
        certificate = builtins.readFile "${keys}/agent_host_key-cert.pub";
        hostKeyFile = "/run/multissh-test/agent_host_key";
        authorizedKeys = [ (builtins.readFile "${keys}/operator_key.pub") ];
        allowTcpForwarding = false;
      };
      systemd.tmpfiles.rules = [
        "d /run/multissh-test 0755 root root -"
      ]
      ++ secret "/run/multissh-test/agent_host_key" "root";
    };

  testScript = ''
    start_all()

    proxy.wait_for_unit("multissh-proxy.service")
    proxy.wait_for_open_port(2022)
    proxy.wait_for_open_port(8080)
    agent.wait_for_unit("multissh-agent.service")

    login = "ssh -J operator@localhost:2022 root@testbox"

    with subtest("a login through the proxy reaches the agent, as root, with the system's shell"):
        proxy.wait_until_succeeds(f"{login} true", timeout=120)
        assert proxy.succeed(f"{login} id -u").strip() == "0"
        proxy.succeed(f"{login} 'test \"$SHELL\" = /run/current-system/sw/bin/bash'")
        proxy.succeed(f"{login} 'command -v nixos-rebuild'")

    with subtest("the module turns self-update off and forwarding as declared"):
        unit = agent.succeed("systemctl show -p ExecStart multissh-agent.service")
        assert "-self-update=false" in unit, unit
        assert "-allow-tcp-forwarding=false" in unit, unit

    with subtest("declared lists are copied into the state directory, and a reload keeps agents"):
        proxy.succeed("test -s /var/lib/multissh/declared/users_authorized_keys")
        proxy.succeed("test -e /var/lib/multissh/declared/revoked_keys")
        pid = proxy.succeed("systemctl show -p MainPID --value multissh-proxy.service").strip()
        proxy.succeed("systemctl reload multissh-proxy.service")
        assert proxy.succeed("systemctl show -p MainPID --value multissh-proxy.service").strip() == pid
        proxy.succeed(f"{login} true")

    with subtest("an agent of the same source as the dist build, but another binary, is told apart by its revision"):
        dist = "/var/lib/multissh/dist/linux-${goarch}"
        proxy.succeed(f"cp ${agentPkg}/bin/multissh-agent {dist} && chmod 0644 {dist} && echo >> {dist}")
        proxy.succeed("systemctl reload multissh-proxy.service")
        proxy.wait_until_succeeds("ssh -T -n -p 2022 operator@localhost | grep -F 'v2 ${expectedState}'", timeout=30)

    with subtest("enrolment is off"):
        proxy.succeed("curl -s -o /dev/null -w '%{http_code}' -X POST http://localhost:8080/enroll | grep -q 403")
  '';
}
