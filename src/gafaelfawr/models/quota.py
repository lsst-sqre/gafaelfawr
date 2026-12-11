"""Models for user quotas."""

from typing import Self

from pydantic import AliasGenerator, BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

__all__ = [
    "DownloadQuota",
    "NotebookQuota",
    "Quota",
    "QuotaConfig",
    "TapQuota",
]


class DownloadQuota(BaseModel):
    """Download quotas for users."""

    model_config = ConfigDict(extra="forbid")

    datalink: int | None = Field(
        None,
        title="DataLink bytes",
        description=(
            "Quota on the total size of images offered via DataLink. This"
            " restriction is applied before returning the signed URLs and"
            " assuming the user has downloaded in full every signed URL"
            " previously returned."
        ),
    )

    def add(self, other: Self | None) -> Self:
        """Add an additional download quota to this one."""
        if not other:
            return self
        datalink = self.datalink or other.datalink
        if self.datalink and other.datalink:
            datalink = self.datalink + other.datalink
        else:
            datalink = self.datalink or other.datalink
        return type(self)(datalink=datalink)

    def override(self, other: Self | None) -> Self:
        """Override another download quota with this one."""
        if not other:
            return self
        datalink = self.datalink
        if other.datalink is not None:
            datalink = other.datalink
        return type(self)(datalink=datalink)


class NotebookQuota(BaseModel):
    """Notebook Aspect quota information for a user."""

    model_config = ConfigDict(extra="forbid")

    cpu: float = Field(..., title="CPU equivalents", examples=[4.0])

    memory: float = Field(
        ..., title="Maximum memory use (GiB)", examples=[16.0]
    )

    spawn: bool = Field(
        True,
        title="Spawning allowed",
        description="Whether the user is allowed to spawn a notebook",
    )

    def add(self, other: Self | None) -> Self:
        """Add an additional notebook quota to this one."""
        if not other:
            return self
        return type(self)(
            cpu=self.cpu + other.cpu,
            memory=self.memory + other.memory,
            spawn=self.spawn & other.spawn,
        )


class TapQuota(BaseModel):
    """TAP quota information for a user."""

    model_config = ConfigDict(
        alias_generator=AliasGenerator(validation_alias=to_camel),
        extra="forbid",
        validate_by_name=True,
    )

    concurrent: int = Field(..., title="Concurrent queries", examples=[5])

    bytes_billed: int | None = Field(
        None, title="Bytes billed", examples=[10737418240]
    )

    bytes_processed: int | None = Field(
        None, title="Bytes processed", examples=[107374182400]
    )

    def add(self, other: Self | None) -> Self:
        """Add an additional TAP quota to this one."""
        if not other:
            return self
        if self.bytes_billed is None:
            bytes_billed = other.bytes_billed
        elif other.bytes_billed is None:
            bytes_billed = self.bytes_billed
        else:
            bytes_billed = self.bytes_billed + other.bytes_billed
        if self.bytes_processed is None:
            bytes_processed = other.bytes_processed
        elif other.bytes_processed is None:
            bytes_processed = self.bytes_processed
        else:
            bytes_processed = self.bytes_processed + other.bytes_processed
        return type(self)(
            concurrent=self.concurrent + other.concurrent,
            bytes_billed=bytes_billed,
            bytes_processed=bytes_processed,
        )

    def override(self, other: Self) -> Self:
        """Override another TAP quota with this one."""
        bytes_billed = self.bytes_billed
        if other.bytes_billed is not None:
            bytes_billed = other.bytes_billed
        bytes_processed = self.bytes_processed
        if other.bytes_processed is not None:
            bytes_processed = other.bytes_processed
        return type(self)(
            concurrent=other.concurrent,
            bytes_billed=bytes_billed,
            bytes_processed=bytes_processed,
        )


class Quota(BaseModel):
    """Quota information for a user."""

    model_config = ConfigDict(extra="forbid")

    api: dict[str, int] = Field(
        {},
        title="API quotas",
        description=(
            "Mapping of service names to allowed requests per minute."
        ),
        examples=[
            {
                "datalinker": 500,
                "hips": 2000,
                "tap": 500,
                "vo-cutouts": 100,
            }
        ],
    )

    disk: dict[str, int] = Field(
        {},
        title="Disk quotas",
        description=(
            "Mapping of mount points to disk quota allocations in bytes"
        ),
        examples=[{"/home": 32212254720}],
    )

    download: DownloadQuota | None = Field(None, title="Download quotas")

    notebook: NotebookQuota | None = Field(
        None, title="Notebook Aspect quotas"
    )

    tap: dict[str, TapQuota] = Field(
        {}, title="TAP quotas", examples=[{"qserv": {"concurrent": 5}}]
    )

    def is_empty(self) -> bool:
        """Whether this quota contains no rules."""
        return (
            not self.api
            and not self.disk
            and not self.download
            and not self.notebook
            and not self.tap
        )

    def override(self, override: Quota) -> Self:
        """Construct a new quota with an override applied.

        Parameters
        ----------
        override
            Quota override information.

        Returns
        -------
        Quota
            Quota information with overrides applied.
        """
        quota = self.model_copy(deep=True)
        quota.api.update(override.api)
        quota.disk.update(override.disk)
        if quota.download:
            quota.download = quota.download.override(override.download)
        else:
            quota.download = override.download
        for tap, tap_override in override.tap.items():
            if tap in quota.tap:
                quota.tap[tap] = quota.tap[tap].override(tap_override)
            else:
                quota.tap[tap] = tap_override
        if override.notebook:
            quota.notebook = override.notebook
        return quota


class QuotaConfig(BaseModel):
    """Quota configuration."""

    model_config = ConfigDict(extra="forbid")

    default: Quota = Field(
        default_factory=Quota,
        title="Default quota",
        description="Default quotas for all users",
    )

    groups: dict[str, Quota] = Field(
        {},
        title="Quota grants by group",
        description="Additional quota grants by group name",
    )

    bypass: set[str] = Field(
        set(),
        title="Groups without quotas",
        description="Groups whose members bypass all quota restrictions",
    )

    def calculate_quota(self, groups: set[str]) -> Quota | None:
        """Calculate user's quota given their group membership.

        Parameters
        ----------
        groups
            Group membership of the user.

        Returns
        -------
        Quota or None
            Quota information for that user or `None` if no quotas apply.
        """
        if groups & self.bypass:
            return None

        # Start with the defaults.
        default = self.default
        download = default.download.model_copy() if default.download else None
        notebook = default.notebook.model_copy() if default.notebook else None
        quota = Quota(
            api=dict(default.api),
            disk=dict(default.disk),
            download=download,
            notebook=notebook,
            tap=dict(default.tap),
        )

        # Merge in group-specific rules.
        for group in groups & set(self.groups.keys()):
            self._merge_group_quota(quota, self.groups[group])

        # Return the results.
        if quota.is_empty():
            return None
        else:
            return quota

    def _merge_group_quota(self, base: Quota, extra: Quota) -> None:
        """Merge quota for a group into an existing quota.

        Parameters
        ----------
        base
            Quota being constructed.
        extra
            Additional quota allocated to a group.
        """
        if base.download:
            base.download = base.download.add(extra.download)
        else:
            base.download = extra.download
        if base.notebook:
            base.notebook = base.notebook.add(extra.notebook)
        else:
            base.notebook = extra.notebook
        for service, rule in extra.tap.items():
            if service in base.tap:
                base.tap[service] = base.tap[service].add(rule)
            else:
                base.tap[service] = rule
        for mount, quota in extra.disk.items():
            base.disk[mount] = base.disk.get(mount, 0) + quota
        for service, quota in extra.api.items():
            base.api[service] = base.api.get(service, 0) + quota
