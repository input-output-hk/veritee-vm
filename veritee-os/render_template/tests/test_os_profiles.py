import configparser
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml
from render_template.__main__ import render


REPO_ROOT = Path(__file__).resolve().parents[3]
ROOTFS = REPO_ROOT / "veritee-os" / "mkosi" / "rootfs"


def load_profile(name: str) -> dict:
    with (REPO_ROOT / "veritee-os" / name).open(encoding="utf-8") as config:
        return yaml.safe_load(config)


def render_profile(template_path: Path, profile: dict) -> str:
    return render(profile, template_path.name, str(template_path.parent))


def active_setting(rendered: str, name: str) -> str:
    prefix = f"{name}="
    matches = [line for line in rendered.splitlines() if line.startswith(prefix)]
    if len(matches) != 1:
        raise AssertionError(f"expected one active {name} setting, got {matches}")
    return matches[0]


def extra_trees(profile: dict) -> list[str]:
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(render_profile(ROOTFS / "mkosi.conf.j2", profile))
    # mkosi loads mkosi.extra automatically, before explicitly configured trees.
    return ["mkosi.extra", *config["Content"].get("ExtraTrees", "").split()]


def assert_default_deny_egress(test_case: unittest.TestCase, profile: dict) -> None:
    for family in ("v4", "v6"):
        with test_case.subTest(family=family):
            rendered = render_profile(
                ROOTFS / "mkosi.extra" / "etc" / "iptables" / f"rules.{family}.j2",
                profile,
            )
            test_case.assertIn(
                "-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                rendered,
            )
            test_case.assertIn("-A OUTPUT -j TEMENOS-APP-OUTBOUND", rendered)
            test_case.assertIn("-A OUTPUT -j DROP", rendered)
            test_case.assertIn("-A TEMENOS-CONTAINER-EGRESS -j DROP", rendered)


def assert_firewall_syntax(test_case: unittest.TestCase, profile: dict) -> None:
    for family, parser in (
        ("v4", "iptables-restore-translate"),
        ("v6", "ip6tables-restore-translate"),
    ):
        with test_case.subTest(family=family):
            rendered = render_profile(
                ROOTFS / "mkosi.extra" / "etc" / "iptables" / f"rules.{family}.j2",
                profile,
            )
            with tempfile.NamedTemporaryFile(mode="w") as rules_file:
                rules_file.write(rendered)
                rules_file.flush()
                result = subprocess.run(
                    [parser, "-f", rules_file.name],
                    check=False,
                    capture_output=True,
                    text=True,
                )
            test_case.assertEqual(result.returncode, 0, result.stderr)


class ReleaseOsProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = load_profile("config-azure.yaml")

    def test_release_kernel_has_no_serial_console(self):
        rendered = render_profile(ROOTFS / "mkosi.conf.j2", self.profile)
        self.assertNotIn("console=ttyS0", active_setting(rendered, "KernelCommandLine"))

    def test_release_firewall_does_not_allow_ssh(self):
        for family in ("v4", "v6"):
            with self.subTest(family=family):
                rendered = render_profile(
                    ROOTFS / "mkosi.extra" / "etc" / "iptables" / f"rules.{family}.j2",
                    self.profile,
                )
                self.assertNotIn("--dport 22", rendered)

    def test_release_firewall_keeps_default_deny_egress(self):
        assert_default_deny_egress(self, self.profile)

    def test_release_firewall_has_valid_iptables_syntax(self):
        assert_firewall_syntax(self, self.profile)

    def test_release_image_omits_debug_services(self):
        self.assertEqual(extra_trees(self.profile), ["mkosi.extra"])
        wants = ROOTFS / "mkosi.extra/etc/systemd/system/multi-user.target.wants"
        self.assertEqual({p.name for p in wants.iterdir()}, {
            "azure-provisioning.service", "attestation_server.service",
        })
        for unit in wants.iterdir():
            self.assertEqual(unit.readlink().as_posix(), "/etc/systemd/system/" + unit.name)


class DebugOsProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = load_profile("config-azure.debug.yaml")

    def test_debug_kernel_has_serial_console(self):
        rendered = render_profile(ROOTFS / "mkosi.conf.j2", self.profile)
        self.assertIn("console=ttyS0", active_setting(rendered, "KernelCommandLine"))

    def test_debug_firewall_allows_ssh(self):
        for family in ("v4", "v6"):
            with self.subTest(family=family):
                rendered = render_profile(
                    ROOTFS / "mkosi.extra" / "etc" / "iptables" / f"rules.{family}.j2",
                    self.profile,
                )
                self.assertIn("--dport 22", rendered)

    def test_debug_firewall_keeps_default_deny_egress(self):
        assert_default_deny_egress(self, self.profile)

    def test_debug_firewall_has_valid_iptables_syntax(self):
        assert_firewall_syntax(self, self.profile)

    def test_debug_image_includes_debug_services(self):
        self.assertEqual(extra_trees(self.profile), ["mkosi.extra", "mkosi.debug"])
        wants = ROOTFS / "mkosi.debug/etc/systemd/system/multi-user.target.wants"
        self.assertEqual({p.name for p in wants.iterdir()}, {
            "start_ssh.service", "restart-serial-console.service",
        })
        for unit in wants.iterdir():
            self.assertEqual(unit.readlink().as_posix(), "/etc/systemd/system/" + unit.name)


class AwsOsProfileTests(unittest.TestCase):
    def test_release_disables_cloud_user_data_and_debug_user_provisioning(self):
        template = (REPO_ROOT / 'veritee-os/mkosi/aws/rootfs/mkosi.extra'
                    '/etc/cloud/cloud.cfg.d/90-veritee-aws.cfg.j2')
        for debug in (False, True):
            with self.subTest(debug=debug):
                profile = load_profile('config-aws.debug.yaml' if debug else 'config-aws.yaml')
                config = yaml.safe_load(render_profile(template, profile))
                self.assertEqual(config['datasource_list'], ['Ec2'])
                self.assertTrue(config['disable_root'])
                self.assertFalse(config['ssh_pwauth'])
                if debug:
                    self.assertEqual(config['users'][0]['name'], 'ubuntu')
                    self.assertTrue(config['users'][0]['lock_passwd'])
                    self.assertEqual(config['users'][0]['sudo'], ['ALL=(ALL) NOPASSWD:ALL'])
                else:
                    self.assertFalse(config['allow_userdata'])
                    self.assertEqual(config['users'], [])

    def test_postinst_masks_release_provisioning_units_but_keeps_debug_access(self):
        units = {'cloud-init-local.service', 'cloud-init.service',
                 'cloud-config.service', 'cloud-final.service'}
        for debug in (False, True):
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                root = work / 'root'
                profile = load_profile('config-aws.debug.yaml' if debug else 'config-aws.yaml')
                for name in ('boot', 'etc/modprobe.d', 'var/lib/dbus',
                             'usr/lib/systemd/system-generators',
                             'usr/lib/modules/' + profile['kernel_version']):
                    (root / name).mkdir(parents=True, exist_ok=True)
                (root / 'boot' / ('config-' + profile['kernel_version'])).write_text(
                    'CONFIG_SEV_GUEST=m\nCONFIG_AMD_MEM_ENCRYPT=y\n'
                    'CONFIG_DM_VERITY=m\nCONFIG_SQUASHFS=m\nCONFIG_OVERLAY_FS=m\n')
                (root / 'usr/lib/systemd/system-generators/systemd-gpt-auto-generator').touch()
                (root / 'usr/lib/modules' / profile['kernel_version'] / 'modules.builtin').write_text('fixture')
                (work / 'blacklist.conf').touch()
                (work / 'systemctl').write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$UNIT_LOG"\n')
                (work / 'systemctl').chmod(0o755)
                log = work / 'units.log'
                result = subprocess.run(['bash'], input=render_profile(ROOTFS / 'mkosi.postinst.j2', profile),
                    cwd=work, env={**os.environ, 'BUILDROOT': str(root), 'UNIT_LOG': str(log),
                                   'PATH': str(work) + ':' + os.environ['PATH']},
                    text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                actions = [line.split()[1:] for line in log.read_text().splitlines()]
                for unit in units:
                    self.assertTrue(any(action[0] == ('enable' if debug else 'mask')
                                        and unit in action[1:] for action in actions), unit)
                    self.assertFalse(any(action[0] == ('mask' if debug else 'enable')
                                         and unit in action[1:] for action in actions), unit)

    def test_every_requested_aws_package_has_an_exact_version_in_the_snapshot_lock(self):
        lock = REPO_ROOT / 'veritee-os/mkosi/aws/common/mkosi.pkgmngr/etc/apt/preferences.d/10-veritee-aws.pref'
        versions = {}
        for stanza in lock.read_text().split('\n\n'):
            fields = dict(line.split(': ', 1) for line in stanza.splitlines()
                          if ': ' in line and not line.startswith('#'))
            if fields.get('Package') == '*':
                self.assertEqual(fields.get('Pin-Priority'), '-1')
            elif 'Package' in fields:
                self.assertTrue(fields['Pin'].startswith('version '))
                for package in fields['Package'].split():
                    versions[package] = fields['Pin'].removeprefix('version ')
        for name in ('config-aws.yaml', 'config-aws.debug.yaml'):
            profile = load_profile(name)
            self.assertEqual(profile['kernel_package'], 'linux-image-' + profile['kernel_version'])
            for template in ('rootfs', 'initrd'):
                with self.subTest(profile=name, template=template):
                    config = configparser.ConfigParser(interpolation=None, strict=False)
                    config.read_string(render_profile(REPO_ROOT / f'veritee-os/mkosi/{template}/mkosi.conf.j2', profile))
                    for request in config['Content']['Packages'].split():
                        if request.startswith('/repository/'):
                            continue  # Vendored Docker .deb identities are checked before staging.
                        self.assertIn('=', request, 'Unpinned package: ' + request)
                        package, version = request.split('=', 1)
                        self.assertEqual(versions.get(package), version, request)

    def test_aws_uses_the_common_protected_partition_layout(self):
        dockerfile = (REPO_ROOT / 'build/Dockerfile').read_text()
        self.assertIn(
            'COPY veritee-os/mkosi/rootfs/mkosi.repart /rootfs/mkosi.repart',
            dockerfile,
        )
        self.assertFalse((REPO_ROOT / 'veritee-os/mkosi/aws/mkosi.repart').exists())
        self.assertFalse((REPO_ROOT / 'veritee-os/mkosi/aws/mkosi.conf.j2').exists())
        self.assertIn('FROM os-boot-project AS aws-os-project', dockerfile)
        self.assertIn('COPY --from=aws-os-project / /src/project', dockerfile)
        root = (ROOTFS / 'mkosi.repart/10-root.conf').read_text()
        self.assertIn('Format=squashfs', root)
        self.assertIn('Verity=data', root)
        verity = (ROOTFS / 'mkosi.repart/11-root-verity.conf').read_text()
        self.assertIn('Verity=hash', verity)
        self.assertIn('VerityMatchKey=root', verity)
        extension = (REPO_ROOT / 'veritee-os/mkosi/extend-os.repart/11-root-verity.conf').read_text()
        self.assertIn('Type=root-verity', extension)
        self.assertNotIn('{%', extension)

    def test_release_and_debug_keep_verified_root_and_volatile_writes(self):
        project = ROOTFS
        for name in ('config-aws.yaml', 'config-aws.debug.yaml'):
            with self.subTest(profile=name):
                profile = load_profile(name)
                config = render_profile(project / 'mkosi.conf.j2', profile)
                command_line = active_setting(config, 'KernelCommandLine').split('=', 1)[1].split()
                self.assertIn('ro', command_line)
                self.assertIn('systemd.volatile=overlay', command_line)
                self.assertNotIn('rw', command_line)
                for module in ('dm-verity', 'squashfs', 'overlay'):
                    self.assertIn(module, config)

    def test_shared_templates_keep_ssh_in_debug_only_and_have_valid_shell(self):
        project = ROOTFS
        for debug in (False, True):
            with self.subTest(debug=debug):
                profile = load_profile('config-aws.debug.yaml' if debug else 'config-aws.yaml')
                config = render_profile(project / 'mkosi.conf.j2', profile)
                hook = render_profile(project / 'mkosi.postinst.j2', profile)
                result = subprocess.run(['bash', '-n'], input=hook, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual('openssh-server' in config, debug)
                self.assertEqual('enable ssh.service' in hook, debug)
                self.assertEqual('mask ssh.service ssh.socket' in hook, not debug)
                cloud_init = 'cloud-init-local.service cloud-init.service cloud-config.service cloud-final.service'
                self.assertEqual('enable ' + cloud_init in hook, debug)
                self.assertEqual('mask ' + cloud_init in hook, not debug)
                self.assertEqual('console=ttyS0' in active_setting(config, 'KernelCommandLine'), debug)
                self.assertNotIn('RootPassword=root', config)
                self.assertNotIn('tpm2-tools', config)
                self.assertNotIn('/dev/tpm', config + hook)

    def test_aws_reserves_pcr15_in_both_boot_phases(self):
        common = REPO_ROOT / 'veritee-os/mkosi/aws/common/mkosi.extra/etc/systemd/system'
        for unit in ('systemd-pcrmachine.service', 'systemd-pcrfs-root.service',
                     'systemd-pcrfs@.service'):
            self.assertEqual((common / unit).readlink().as_posix(), '/dev/null')
        dockerfile = (REPO_ROOT / 'build/Dockerfile').read_text()
        self.assertIn('COPY veritee-os/mkosi/aws/common /rootfs', dockerfile)
        self.assertIn('COPY veritee-os/mkosi/aws/common /initrd', dockerfile)


if __name__ == "__main__":
    unittest.main()
