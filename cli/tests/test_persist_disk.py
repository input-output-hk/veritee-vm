"""No Azure credentials or real disks are used by these tests."""

import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest import mock

import typer

from veritee import cli
from veritee.persist_disk import (
    APP_TAG, COMPONENT, PROFILE, REQUEST_TAG,
    AzureDisk, DiskError, Identity, application_id, size_gib,
)


class PersistDiskTests(unittest.TestCase):
    def setUp(self):
        self.app = "b" * 64
        self.commands = []
        self.disk = AzureDisk(self.app, "sub", self.run_az)
        self.azure = {
            "id": self.disk.resource_id, "uniqueId": "c0f1cc19-e0f2-4c7a-b541-7b09ac897af5",
            "tags": {APP_TAG: self.app, "veritee_component": COMPONENT},
            "location": "eastus", "diskSizeGB": 2, "sku": {"name": "Premium_LRS"},
            "maxShares": 1, "diskState": "Unattached", "provisioningState": "Succeeded",
        }
        self.identity = Identity.from_disk(self.azure)
        self.disks = [self.azure]
        self.group_exists = True
        self.group_tags = self.azure["tags"].copy()
        self.vm = "/subscriptions/sub/resourceGroups/demo/providers/Microsoft.Compute/virtualMachines/app"
        self.lun = 0

    def run_az(self, args, **kwargs):
        self.assertEqual(args[0], "az")
        self.assertEqual(args[-4:-2], ["--subscription", "sub"])
        cmd = args[1:-4]
        self.commands.append(cmd)
        result = None
        if cmd[:2] == ["resource", "list"]:
            self.assertIn("Microsoft.Compute/disks", cmd)
            self.assertIn(self.app, cmd[cmd.index("--query") + 1])
            result = [d["id"] for d in self.disks if (d.get("tags") or {}).get(APP_TAG) == self.app]
        elif cmd[:2] == ["disk", "list"]:
            self.assertTrue(self.group_exists)
            self.assertEqual(cmd[2:], ["--resource-group", self.disk.group])
            result = self.disks
        elif cmd[:2] == ["group", "exists"]:
            result = self.group_exists
        elif cmd[:2] == ["group", "show"]:
            result = {"tags": self.group_tags}
        elif cmd[:2] == ["group", "create"]:
            self.assertFalse(self.group_exists)
            self.group_exists = True
        elif cmd[:2] == ["disk", "create"]:
            self.disks.append(self.azure)
        elif cmd[:2] == ["disk", "delete"]:
            self.assertEqual(cmd[3], self.azure["id"])
            self.disks.clear()
        elif cmd[:2] == ["vm", "show"]:
            result = {"storageProfile": {"dataDisks": [{
                "managedDisk": {"id": self.disk.resource_id}, "lun": self.lun,
            }]}}
        elif cmd[:3] == ["vm", "disk", "detach"]:
            self.azure.update(managedBy=None, diskState="Unattached")
        elif cmd[:2] not in (["vm", "deallocate"], ["tag", "update"]):
            self.fail(f"unexpected Azure command {cmd[:2]}")
        return SimpleNamespace(stdout=json.dumps(result))

    def test_public_id_matches_warden_without_generating_a_key(self):
        expected = hashlib.sha256(b"1234").hexdigest()
        self.assertEqual(application_id(None, "1234"), expected)
        self.assertEqual(application_id(expected, None), expected)
        for value, key in [(None, None), ("aa", None), (self.app, "1234"), ("F"*64, None)]:
            with self.assertRaises(DiskError):
                application_id(value, key)
        with TemporaryDirectory() as d, mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(cli.existing_app_key(Path(d) / "metadata.json", None))
            self.assertFalse((Path(d) / cli.APP_KEY_FILE).exists())

    def test_whole_gibibytes(self):
        self.assertEqual(size_gib(cli.resolve_persist_size(None, {})), 2)
        for text, value in [("2048M", 2), ("1073741824", 1), ("1T", 1024), ("8G", 8)]:
            self.assertEqual(size_gib(text), value)
        for text in ["0G", "1M", "2.5G", "32T", "external"]:
            with self.assertRaises(DiskError):
                size_gib(text)

    def test_os_profile_does_not_leak_into_old_packages(self):
        with TemporaryDirectory() as d:
            manifest = Path(d) / "disk.manifest"
            manifest.write_text(json.dumps([{"label": "app", "roothash": "a" * 64}]))
            pcrs = Path(d) / "pcrs.json"
            for profile in (PROFILE, None):
                cli.write_application_root_hash(manifest, pcrs, persist_profile=profile)
                self.assertEqual(json.loads(pcrs.read_text()).get("persist_profile"), profile)

    def test_new_disk_then_reuse(self):
        self.disks.clear()
        self.group_exists = False
        for recorded in (None, self.identity):
            self.assertEqual(self.disk.prepare("Test", "East US", 2, recorded), self.identity)
        create, = [c for c in self.commands if c[:2] == ["disk", "create"]]
        for fragment in (self.disk.group, APP_TAG + "=" + self.app, "Premium_LRS", "temenos_app_name=Test"):
            self.assertIn(fragment, create)
        self.assertEqual(create[create.index("--max-shares")+1], "1")

    def test_accept_older_cli_size_spelling_but_require_a_size(self):
        self.azure["diskSizeGb"] = self.azure.pop("diskSizeGB")
        self.assertEqual(self.disk.prepare("Test", "eastus", 2, self.identity), self.identity)
        del self.azure["diskSizeGb"]
        with self.assertRaises(DiskError):
            self.disk.prepare("Test", "eastus", 2, self.identity)

    def test_never_create_or_reuse_a_disk_in_an_unrelated_group(self):
        for disks in ([], [self.azure]):
            for tags in ({}, {**self.azure["tags"], "temenos_deployment_id": "wrong"}):
                self.disks, self.group_tags = disks, tags
                with self.subTest(existing=bool(disks), tags=tags), self.assertRaisesRegex(DiskError, "resource group"):
                    self.disk.prepare("Test", "eastus", 2, None)
        self.assertFalse(any("create" in c for c in self.commands))

    def test_duplicate_tag_in_another_group_prevents_creation(self):
        self.group_exists = False
        self.disks = [{**self.azure, "id": "another-group/disk"}]
        with self.assertRaises(DiskError):
            self.disk.prepare("Test", "eastus", 2, None)
        self.assertFalse(any("create" in c for c in self.commands))

    def test_bad_inventory_and_ambiguous_or_incompatible_disks(self):
        for changes in [
            {"tags": {}}, {"location": "westus"}, {"diskSizeGB": 4}, {"maxShares": 2},
            {"diskState": "Attached"}, {"managedBy": self.vm}, {"sku": {"name": "Standard_LRS"}},
            {"provisioningState": "Failed"}, {"uniqueId": "b0f1cc19-e0f2-4c7a-b541-7b09ac897af5"},
        ]:
            self.disks = [{**self.azure, **changes}]
            with self.subTest(changes=changes), self.assertRaises(DiskError):
                self.disk.prepare("Test", "eastus", 2, self.identity)
        for matches in ([], [self.azure, self.azure], [{**self.azure, "id": "another-resource"}]):
            self.disks = matches
            with self.assertRaises(DiskError):
                self.disk.prepare("Test", "eastus", 2, self.identity)
        self.assertTrue(all(c[1] in ("list", "show", "exists") for c in self.commands))

    def test_reset_waits_for_exact_attachment_then_confirmation(self):
        with mock.patch.object(typer, "confirm") as confirm:
            for vm, lun in [(None, 0), (self.vm + "2", 0), (self.vm, 1)]:
                self.azure.update(managedBy=vm, diskState="Attached")
                self.lun = lun
                with self.assertRaises(DiskError):
                    self.disk.signal_guest("demo", "app", self.identity, True)
            confirm.assert_not_called()
            self.lun = 0
            self.disk.signal_guest("demo", "app", self.identity, False)
            self.assertEqual(self.commands[-1][-1], REQUEST_TAG + "=open")
            confirm.assert_not_called()
            self.disk.signal_guest("demo", "app", self.identity, True)
            confirm.assert_called_once()
            self.assertRegex(self.commands[-1][-1], REQUEST_TAG + r"=[a-f0-9]{32}$")
            confirm.side_effect = typer.Abort()
            with self.assertRaises(typer.Abort):
                self.disk.signal_guest("demo", "app", self.identity, True)
            self.assertNotEqual(self.commands[-1][0], "tag")

    def test_detach_is_retryable_and_never_deletes_the_disk(self):
        self.azure.update(managedBy=self.vm, diskState="Attached")
        with self.assertRaises(DiskError):
            self.disk.delete(self.identity)
        for _ in range(2):
            self.disk.detach("demo", "app", self.identity)
        writes = [c[:3] for c in self.commands if c[1] not in ("list", "show", "exists")]
        self.assertEqual(writes, [["vm", "deallocate", "--ids"], ["vm", "disk", "detach"]])
        self.assertEqual(self.disk.lookup(), self.azure)

    def test_explicit_delete_checks_resource_and_unique_id(self):
        for change in [{"id": "other"}, {"tags": {}}, {"uniqueId": "b0f1cc19-e0f2-4c7a-b541-7b09ac897af5"}]:
            self.disks = [{**self.azure, **change}]
            with self.assertRaises(DiskError):
                self.disk.delete(self.identity)
        self.assertTrue(all(c[1] in ("list", "show", "exists") for c in self.commands))

    def test_delete_recovers_after_azure_success_and_inventory_failure(self):
        record = {**self.identity.record(), "subscription_id": "sub", "deployment_id": self.disk.name}
        records = [{**record, "event": "persist_created"}]
        with (
            mock.patch.object(cli, "require_azure_subscription_id", return_value="sub"),
            mock.patch.object(cli, "require_inventory_storage", return_value=("account", "inventory")),
            mock.patch.object(cli, "load_inventory_records", return_value=records),
            mock.patch.object(cli, "azure_operator", return_value={}),
            mock.patch.object(cli, "run_checked", side_effect=self.run_az),
            mock.patch.object(typer, "confirm"),
            mock.patch.object(cli, "append_inventory_record", side_effect=[TimeoutError(), None]) as write,
        ):
            with self.assertRaises(TimeoutError):
                cli.delete_persist_disk(self.app)
            cli.delete_persist_disk(self.app)
            self.assertEqual(write.call_args.kwargs["event"], "persist_deleted")
            records.append({**record, "event": "persist_deleted"})
            cli.delete_persist_disk(self.app)
            self.assertEqual(write.call_count, 2)
        self.assertEqual(len([c for c in self.commands if c[:2] == ["disk", "delete"]]), 1)
        self.assertEqual(cli.deployment_history_summaries(records, []), [])
        with self.assertRaises(DiskError):
            self.disk.recorded([{**records[0], "disk_id": "different"}])
