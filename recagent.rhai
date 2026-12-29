const RECIPE_API = 1;
// recagent, which starts a person's AI, with its launcher, stop switch, rules and
// notices. sudo's settings that name it and the accounts are not in this package:
// they belong to sudo and to the system.
//
// PACKAGE.version and the url and sha256 of SOURCES are filled in by whoever makes a
// system or publishes an update. Recipe starts nothing to install this.
const NEEDS = #{
    outputs: #{ system: "directory" },
    network: ["github.com:443", "release-assets.githubusercontent.com:443", "objects.githubusercontent.com:443"],
    network_max_bytes: 33554432,
};

const ABOUT = #{
    kind: "system",
    part_of_system: true,
    category: "utilities",
    libc: ["glibc", "musl"],
    details: "recagent starts your AI agent with the rights you give it, shows what runs and stops it when you say so.",
    homepage: "https://github.com/LevitateOS/recagent",
    license: "MIT OR Apache-2.0",
};

const PACKAGE = #{ name: "recagent", version: "0.0.0", description: "Start your AI agent, and stop it" };

const SOURCES = #{
    glibc: #{
        url: "https://github.com/LevitateOS/prebuilt/releases/download/unfilled/recagent-systemd.tar.gz",
        sha256: "0000000000000000000000000000000000000000000000000000000000000000",
        strip: false,
        libc: "glibc",
    },
    musl: #{
        url: "https://github.com/LevitateOS/prebuilt/releases/download/unfilled/recagent-openrc.tar.gz",
        sha256: "0000000000000000000000000000000000000000000000000000000000000000",
        strip: false,
        libc: "musl",
    },
};

const FILES = [
    ["glibc/usr/bin/recagent", "usr/bin/recagent", 0o755],
    ["glibc/usr/libexec/recagent/recagent-check", "usr/libexec/recagent/recagent-check", 0o755],
    ["glibc/usr/libexec/recagent/recagent-launcher", "usr/libexec/recagent/recagent-launcher", 0o755],
    ["glibc/usr/libexec/recagent/recagent-start", "usr/libexec/recagent/recagent-start", 0o755],
    ["glibc/usr/lib/systemd/system/recagent.socket", "usr/lib/systemd/system/recagent.socket", 0o644],
    ["glibc/usr/lib/systemd/system/recagent@.service", "usr/lib/systemd/system/recagent@.service", 0o644],
    ["glibc/usr/lib/systemd/system/recagent-stop.socket", "usr/lib/systemd/system/recagent-stop.socket", 0o644],
    ["glibc/usr/lib/systemd/system/recagent-stop@.service", "usr/lib/systemd/system/recagent-stop@.service", 0o644],
    ["glibc/usr/lib/systemd/system/recagent-rules.socket", "usr/lib/systemd/system/recagent-rules.socket", 0o644],
    ["glibc/usr/lib/systemd/system/recagent-watch.path", "usr/lib/systemd/system/recagent-watch.path", 0o644],
    ["glibc/usr/lib/systemd/system/recagent-watch.service", "usr/lib/systemd/system/recagent-watch.service", 0o644],
    ["glibc/usr/lib/tmpfiles.d/recagent.conf", "usr/lib/tmpfiles.d/recagent.conf", 0o644],
    ["glibc/usr/share/polkit-1/actions/org.levitateos.recagent.policy", "usr/share/polkit-1/actions/org.levitateos.recagent.policy", 0o644],
    ["glibc/etc/profile.d/recagent-notice.sh", "etc/profile.d/recagent-notice.sh", 0o644],
    ["glibc/etc/xdg/autostart/recagent-notice.desktop", "etc/xdg/autostart/recagent-notice.desktop", 0o644],
    ["glibc/usr/lib/systemd/system/sockets.target.wants/", "usr/lib/systemd/system/sockets.target.wants/"],
    ["glibc/usr/lib/systemd/system/paths.target.wants/", "usr/lib/systemd/system/paths.target.wants/"],
    ["glibc/usr/share/licenses/recagent/LICENSE-MIT", "usr/share/licenses/recagent/LICENSE-MIT", 0o644],
    ["glibc/usr/share/licenses/recagent/LICENSE-APACHE", "usr/share/licenses/recagent/LICENSE-APACHE", 0o644],
    ["glibc/usr/share/licenses/recagent/THIRD-PARTY-LICENSES.txt", "usr/share/licenses/recagent/THIRD-PARTY-LICENSES.txt", 0o644],
    ["musl/usr/bin/recagent", "usr/bin/recagent", 0o755],
    ["musl/usr/libexec/recagent/recagent-check", "usr/libexec/recagent/recagent-check", 0o755],
    ["musl/usr/libexec/recagent/recagent-launcher", "usr/libexec/recagent/recagent-launcher", 0o755],
    ["musl/usr/libexec/recagent/recagent-start", "usr/libexec/recagent/recagent-start", 0o755],
    ["musl/etc/init.d/recagent", "etc/init.d/recagent", 0o755],
    ["musl/usr/share/polkit-1/actions/org.levitateos.recagent.policy", "usr/share/polkit-1/actions/org.levitateos.recagent.policy", 0o644],
    ["musl/etc/profile.d/recagent-notice.sh", "etc/profile.d/recagent-notice.sh", 0o644],
    ["musl/etc/xdg/autostart/recagent-notice.desktop", "etc/xdg/autostart/recagent-notice.desktop", 0o644],
    ["musl/etc/bash/recagent-notice.sh", "etc/bash/recagent-notice.sh", 0o644],
    ["musl/etc/runlevels/default/", "etc/runlevels/default/"],
    ["musl/usr/share/licenses/recagent/LICENSE-MIT", "usr/share/licenses/recagent/LICENSE-MIT", 0o644],
    ["musl/usr/share/licenses/recagent/LICENSE-APACHE", "usr/share/licenses/recagent/LICENSE-APACHE", 0o644],
    ["musl/usr/share/licenses/recagent/THIRD-PARTY-LICENSES.txt", "usr/share/licenses/recagent/THIRD-PARTY-LICENSES.txt", 0o644],
];
