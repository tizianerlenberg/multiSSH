{
  description = "multiSSH: reverse jump host. Agent and proxy packages and NixOS modules";

  # nixos-26.05 ships the Go release go.mod asks for. A consumer usually
  # replaces this with its own nixpkgs (inputs.multissh.inputs.nixpkgs.follows),
  # which then needs a Go at least that new.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAll = f: lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});

      # The commit, so the version names what was built. The proxy and agent
      # identify a build by the hash of the executable, as they do for every
      # other build; the agent also reports the revision, for display.
      version = "0-${self.shortRev or self.dirtyShortRev or "unknown"}";

      # Only a clean checkout has self.rev. A dirty or unknown tree reports no
      # revision at all, never the one it was derived from.
      revision = self.rev or null;

      packagesFor = pkgs: {
        agent = pkgs.callPackage ./nix/package.nix {
          component = "agent";
          inherit version revision;
        };
        proxy = pkgs.callPackage ./nix/package.nix {
          component = "proxy";
          inherit version;
        };
      };

      # The modules default to this flake's packages for the machine they are
      # evaluated for, so a consumer needs no overlay.
      withPackages =
        module:
        { pkgs, ... }:
        {
          imports = [ module ];
          _module.args.multisshPackages = packagesFor pkgs;
        };
    in
    {
      packages = forAll (_: pkgs: packagesFor pkgs);

      nixosModules = {
        agent = withPackages ./nix/agent.nix;
        proxy = withPackages ./nix/proxy.nix;
      };

      checks = forAll (
        system: pkgs:
        {
          inherit (self.packages.${system}) agent proxy;
        }
        // lib.optionalAttrs pkgs.stdenv.isLinux {
          # Two VMs: a proxy and an agent enrolled offline, configured only
          # through the modules, and a login through the proxy to the agent.
          vm = pkgs.testers.runNixOSTest (import ./nix/test.nix { inherit self pkgs; });
        }
      );

      formatter = forAll (_: pkgs: pkgs.nixfmt);
    };
}
