# The agent and the proxy, built the way deploy/build.sh builds them: static
# (CGO_ENABLED=0), stripped (-s -w) and with -trimpath, which buildGoModule
# always passes.
#
# main.releaseVersion is left at its default. build.sh sets it only for signed
# releases, where it orders self-updates; a Nix machine never self-updates (Nix
# owns the binary), so there is nothing for it to order.
#
# main.sourceStamp is the commit, as build.sh sets it, so the proxy's listing
# can tell a Nix build of the same source from an old one. The source given to
# the build has no .git, so it has to be passed in; null leaves it unstamped.
{
  lib,
  buildGoModule,
  component, # "agent" or "proxy"
  version,
  revision ? null, # the full commit, or null when the tree is not exactly one
}:

assert revision == null || builtins.match "[0-9a-f]{40}" revision != null;

buildGoModule {
  pname = "multissh-${component}";
  inherit version;

  # Only what the Go build reads, so a change to the docs or the deploy
  # scripts does not rebuild anything. docs/spikes are separate modules.
  src = lib.fileset.toSource {
    root = ./..;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../cmd
      ../internal
      ../e2e
    ];
  };

  # Shared by both packages, so the dependencies are fetched once. Update it
  # whenever go.mod or go.sum change: set it to lib.fakeHash, run
  # `nix build .#agent` and copy the hash Nix reports.
  vendorHash = "sha256-qHO9IxapJbD/Bt7zuAydHOc+/gOe2toCqEcDp2ED8hA=";

  subPackages = [ "cmd/${component}" ];

  env.CGO_ENABLED = 0;
  ldflags = [
    "-s"
    "-w"
  ]
  ++ lib.optional (
    component == "agent" && revision != null
  ) "-X main.sourceStamp=multissh-source-revision:${revision}:";

  # The tests run in CI against the same sources (go test -race). Here they
  # would add minutes to every build, and the end-to-end ones need a PTY and
  # loopback networking the build sandbox does not promise.
  doCheck = false;

  # The binaries are installed under the names the rest of the project uses.
  postInstall = ''
    mv $out/bin/${component} $out/bin/multissh-${component}
  '';

  meta = {
    description =
      if component == "agent" then
        "multiSSH agent: dials out to the proxy and runs its own SSH server"
      else
        "multiSSH proxy: reverse jump host for machines that cannot accept inbound connections";
    homepage = "https://github.com/tizianerlenberg/multiSSH";
    mainProgram = "multissh-${component}";
    platforms = lib.platforms.unix;
  };
}
