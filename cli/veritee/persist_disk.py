"""Azure lifecycle for the external persist disk. Only the guest handles its contents."""

from dataclasses import dataclass
import hashlib
import json
import re
import secrets

import typer


PROFILE = "vault-luks2-v1"
APP_TAG = "veritee_application_id"
DISK_TAG = "veritee_persist_unique_id"
REQUEST_TAG = "veritee_persist_request"
COMPONENT = "veritee-persist"


class DiskError(typer.BadParameter):
    """Refuse an ambiguous or unsafe disk operation."""


def application_id(value, key):
    derived = hashlib.sha256(key.encode()).hexdigest() if key else None
    if value is not None and not re.fullmatch(r"[a-f0-9]{64}", value):
        raise DiskError("Expected a 64-character lowercase hex application ID")
    if value and derived and value != derived:
        raise DiskError("--application-id differs from the available application key")
    if not value and not derived:
        raise DiskError("Pass --application-id or supply the existing application key")
    return value or derived


def size_gib(size):
    match = re.fullmatch(r"([1-9][0-9]{0,15})([KMGT]?)", size)
    if not match:
        raise DiskError("Invalid persist size")
    count, unit = match.groups()
    units = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
    gib, remainder = divmod(int(count) * units[unit], 1024**3)
    if remainder or not 1 <= gib <= 32767:
        raise DiskError("An Azure persist disk requires 1–32767 whole GiB")
    return gib


@dataclass(frozen=True)
class Identity:
    resource_id: str
    unique_id: str

    @classmethod
    def from_disk(cls, disk):
        if not disk.get("id") or not re.fullmatch(
            r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", disk.get("uniqueId") or "", re.I
        ):
            raise DiskError("Azure did not return the disk resource ID and unique ID")
        return cls(disk["id"].lower(), disk["uniqueId"].lower())

    def record(self):
        return {"disk_id": self.resource_id, "disk_unique_id": self.unique_id}


class AzureDisk:
    def __init__(self, app_id, subscription, run):
        self.app_id = application_id(app_id, None)
        self.subscription = subscription
        self.group = f"veritee-persist-{self.app_id}-rg"
        self.name = f"persist-{self.app_id}"
        self.resource_id = (
            f"/subscriptions/{subscription}/resourceGroups/{self.group}"
            f"/providers/Microsoft.Compute/disks/{self.name}"
        )
        self.run = run

    def inventory(self, account, container):
        return dict(storage_account=account, container=container,
                    subscription_id=self.subscription, deployment_id=self.name)

    def recorded(self, records):
        """Replay the independent disk history, rejecting mixed identities."""
        active = None
        for row in records:
            if (row.get("deployment_id") != self.name or row.get("subscription_id") != self.subscription
                    or row.get("disk_id") != self.resource_id.lower() or not row.get("disk_unique_id")):
                raise DiskError("Unexpected record in persist disk inventory")
            disk = Identity(row["disk_id"], row["disk_unique_id"])
            if row["event"] == "persist_created" and active in (None, disk):
                active = disk
            elif row["event"] == "persist_deleted" and active == disk:
                active = None
            else:
                raise DiskError("Inconsistent persist disk inventory")
        return active

    def az(self, *args, read=False):
        result = self.run(["az", *args, "--subscription", self.subscription,
                           "--output", "json" if read else "none"], log_stdout=False)
        if read:
            return json.loads(result.stdout)

    def _find_group_and_disk(self):
        # Check for duplicates across the subscription. Newer Azure CLIs scope
        # "disk list" to one group, so use Compute for the actual disk state.
        tagged = self.az("resource", "list", "--resource-type", "Microsoft.Compute/disks",
                         "--query", f"[?tags.{APP_TAG}=='{self.app_id}'].id", read=True)
        if any(resource.lower() != self.resource_id.lower() for resource in tagged):
            raise DiskError("Another disk is tagged with this application ID")
        if not self.az("group", "exists", "--name", self.group, read=True):
            if tagged:
                raise DiskError("Tagged persist disk has no visible resource group")
            return None, None

        # A retained disk must never be in a group subject to deployment teardown.
        group = self.az("group", "show", "--name", self.group, read=True)
        tags = group.get("tags") or {}
        if (tags.get(APP_TAG) != self.app_id or tags.get("veritee_component") != COMPONENT
                or "temenos_deployment_id" in tags):
            raise DiskError("Unexpected persist resource group")
        disks = self.az("disk", "list", "--resource-group", self.group, read=True)
        matches = [d for d in disks if d["id"].lower() == self.resource_id.lower()
                   or (d.get("tags") or {}).get(APP_TAG) == self.app_id]
        if len(matches) > 1:
            raise DiskError("Multiple disks found for this application ID")
        if not matches:
            return group, None
        disk = matches[0]
        tags = disk.get("tags") or {}
        if (Identity.from_disk(disk).resource_id != self.resource_id.lower()
                or tags.get(APP_TAG) != self.app_id or tags.get("veritee_component") != COMPONENT):
            raise DiskError("Unexpected persist disk resource or tags")
        return group, disk

    def lookup(self):
        return self._find_group_and_disk()[1]

    @staticmethod
    def detached(disk):
        if (disk.get("managedBy") or disk.get("managedByExtended")
                or disk.get("diskState") != "Unattached"):
            raise DiskError("Persist disk is attached or unavailable")

    def prepare(self, name, region, size, recorded):
        group, disk = self._find_group_and_disk()
        if disk is None:
            if recorded:
                raise DiskError("Recorded persist disk is missing. Check the inventory before replacing it")
            if group is None:
                self.az("group", "create", "--name", self.group, "--location", region,
                        "--tags", f"{APP_TAG}={self.app_id}", f"veritee_component={COMPONENT}")
            self.az("disk", "create", "--name", self.name, "--resource-group", self.group,
                    "--location", region, "--size-gb", str(size), "--sku", "Premium_LRS",
                    "--max-shares", "1", "--tags", f"{APP_TAG}={self.app_id}",
                    f"veritee_component={COMPONENT}", f"temenos_app_name={name}")
            disk = self.lookup()
            if disk is None:
                raise DiskError("Created disk is not visible yet. Retry after Azure finishes provisioning")
        identity = Identity.from_disk(disk)
        if recorded and identity != recorded:
            raise DiskError("Disk identity differs from inventory")
        self.detached(disk)
        # Azure CLI versions use both spellings of the size field.
        disk_size = disk.get("diskSizeGB", disk.get("diskSizeGb"))
        if (disk["location"].lower() != region.lower().replace(" ", "") or disk_size != size
                or disk["sku"]["name"] != "Premium_LRS" or disk.get("maxShares") not in (None, 1)
                or disk.get("provisioningState") != "Succeeded"):
            raise DiskError("Persist disk region, size, SKU, sharing or provisioning status mismatch")
        return identity

    def _attachment(self, group, vm, identity, *, allow_detached=False):
        disk = self.lookup()
        if not disk or Identity.from_disk(disk) != identity:
            raise DiskError("Persist disk is missing or its identity changed")
        if allow_detached and not disk.get("managedBy"):
            self.detached(disk)
            return None
        vm_id = (f"/subscriptions/{self.subscription}/resourceGroups/{group}"
                 f"/providers/Microsoft.Compute/virtualMachines/{vm}")
        if ((disk.get("managedBy") or "").lower() != vm_id.lower() or disk.get("managedByExtended")
                or disk.get("maxShares") not in (None, 1) or disk.get("diskState") != "Attached"):
            raise DiskError("Unexpected persist disk attachment")
        machine = self.az("vm", "show", "--ids", vm_id, read=True)
        attached = [d for d in machine["storageProfile"]["dataDisks"] if d["lun"] == 0]
        if len(attached) != 1 or attached[0]["managedDisk"]["id"].lower() != self.resource_id.lower():
            raise DiskError("Expected persist disk at LUN 0")
        return vm_id

    def signal_guest(self, group, vm, identity, reset):
        vm_id = self._attachment(group, vm, identity)
        request = "open"
        if reset:
            typer.confirm(f"Erase the contents of {self.resource_id} and create a fresh key?", abort=True)
            self._attachment(group, vm, identity)
            request = secrets.token_hex(16)
        # This is an untrusted request. Only an admitted guest can perform a reset.
        self.az("tag", "update", "--resource-id", vm_id, "--operation", "Merge",
                "--tags", f"{REQUEST_TAG}={request}")

    def detach(self, group, vm, identity):
        vm_id = self._attachment(group, vm, identity, allow_detached=True)
        if vm_id:
            self.az("vm", "deallocate", "--ids", vm_id)
            self.az("vm", "disk", "detach", "--resource-group", group, "--vm-name", vm,
                    "--name", self.name)
            if self._attachment(group, vm, identity, allow_detached=True):
                raise DiskError("Azure has not detached the persist disk")

    def delete(self, identity):
        disk = self.lookup()
        if disk is None:
            return  # A previous delete may have completed before its audit write.
        if Identity.from_disk(disk) != identity:
            raise DiskError("Refusing to delete a different disk than the one in inventory")
        self.detached(disk)
        self.az("disk", "delete", "--ids", self.resource_id, "--yes")
        if self.lookup() is not None:
            raise DiskError("Azure has not completed persist disk deletion")
