.. _dnssec:

DNSSEC
======

Overview and scope
------------------

octoDNS can turn DNSSEC signing on and off for a zone at the providers that
serve it, and report the zone's signing keys and the DS records to publish for
them. The provider generates and holds the keys. octoDNS never handles private
key material.

A few terms used on this page:

- **Parent**: the zone one level up that delegates to your zone, for example
  ``com.`` for ``example.com.``. You usually change the parent's data for your
  zone through your registrar.
- **DS record**: a record in the parent that holds a digest of one of your
  zone's keys. It's what tells validating resolvers that your zone is signed
  and which key to trust.
- **KSK** (key signing key): the key that the DS at the parent refers to. Some
  providers use a single combined signing key (CSK) instead of a KSK and a
  separate zone signing key (ZSK).

octoDNS doesn't do the following:

- It never publishes or removes the DS at the parent or registrar for you.
  You do that yourself, with the DS records that octoDNS reports.
- It doesn't manage keys or key rollovers. The provider does.
- It doesn't support multi-signer DNSSEC, where several providers sign the
  same zone. A zone can have at most one signing target.

Only providers whose module sets ``SUPPORTS_DNSSEC`` can sign a zone. Provider
support ships separately in each provider module, so check your provider's
documentation to see whether it supports DNSSEC.

Configuration
-------------

``dnssec`` is an optional mapping on a zone's config in the main config file.

``dnssec.enabled``
..................

``enabled`` has three states:

- ``true``: make sure the zone is signed.
- ``false``: make sure the zone isn't signed.
- Absent: leave the provider's current signing setting alone. octoDNS doesn't
  look at it.

.. code-block:: yaml

   zones:
     example.com.:
       sources:
         - config
       targets:
         - signer
       dnssec:
         enabled: true

``dnssec.targets``
..................

``targets`` is an optional list that scopes ``enabled`` to the targets it
names. Without it, ``enabled`` applies to all of the zone's targets.

.. code-block:: yaml

   zones:
     example.com.:
       sources:
         - config
       targets:
         - signer
         - backup
       dnssec:
         enabled: true
         targets:
           - signer

In this example only ``signer`` is managed for DNSSEC. ``backup`` gets the
zone's records only. octoDNS doesn't ask an unlisted target for its signing
state, doesn't change it, and doesn't warn about it.

.. warning::

   Leaving a target out of ``dnssec.targets`` means octoDNS doesn't manage its
   signing. It doesn't mean octoDNS has verified that the target is unsigned.
   Removing a target from the list doesn't stop signing there.

   A target left out of the list is left out of the signing checks below, and
   octoDNS never asks it for its signing state. It still has to be a
   configured provider. While a DS is published at the parent, a
   target left out of the list must not be in the zone's delegation, in the
   parent's NS records for the zone or the zone's apex NS records. Resolvers
   that reach its nameservers get unsigned answers and treat the zone as bogus.
   octoDNS doesn't check this.

The ``targets`` list must follow these rules, or octoDNS raises an error:

- It's a non-empty list of target names, with no duplicates.
- Every name in it is one of the zone's ``targets``.
- ``enabled`` is set.

Alias and dynamic zones
.......................

An alias zone follows its source zone's ``dnssec`` config and targets. Setting
``dnssec`` on an alias zone is an error.

A dynamic zone config (see :ref:`dynamic-zone-config`) can set ``dnssec``.
Every zone it matches gets the same setting, so a single ``enabled: false``
applies to all of them.

``manager.dnssec.strict``
.........................

Before planning a zone with ``enabled: true``, octoDNS checks the zone's active
targets, the ones that ``dnssec.enabled`` applies to:

- Every active target must support DNSSEC. A resolver that gets an unsigned
  answer from one nameserver while the parent has a DS treats the zone as
  bogus.
- At most one active target can sign the zone, because multi-signer DNSSEC
  isn't supported.

Targets left out of ``dnssec.targets`` are left out of these checks and
octoDNS never asks them for their signing state, see the warning under
`dnssec.targets`_. They still have to be configured providers, see below.

These checks run for each zone that takes part in an ``octodns-sync``, against
all of the zone's configured targets, not only the ones selected for the run.
``octodns-validate`` runs them as well. A violation looks like this::

  octodns.manager.ManagerException: Zone mixed.tests. has dnssec enabled, but targets cannot sign it: plain; every active target must sign a DNSSEC-enabled zone

``manager.dnssec.strict`` controls what happens on a violation. It defaults to
``true``, which raises an error. With ``false``, octoDNS logs each violation as
a warning and continues:

.. code-block:: yaml

   manager:
     dnssec:
       strict: false

With ``strict: false``, each target is still subject to its own
``strict_supports`` setting (see :doc:`configuration`). A target that can't
sign raises an error at plan time unless its ``strict_supports`` is ``false``,
in which case it logs a warning and serves the zone's records unsigned. More
than one signing target means each target signs the zone with its own,
unrelated keys.

Whenever ``enabled`` is set, ``true`` or ``false``, every one of the zone's
targets must be a configured provider. An unknown target always raises an
error, whatever ``strict`` says.

``manager.dnssec.ds_lookup``
............................

``manager.dnssec.ds_lookup`` sets how octoDNS looks up a zone's DS records at
its parent, both for the safety checks before signing stops (see
`Safety checks before stopping signing`_) and for
``octodns-dnssec --check-parent``. It takes one of these values:

``resolver`` (default)
  Ask the system's recursive resolver. The answer is that resolver's view of
  the parent and may come from its cache. With split DNS, the resolver may ask
  an internal server instead of the public parent.

``authoritative``
  Ask the parent's authoritative servers directly. octoDNS starts at the root
  servers, whose addresses are built in, and follows referrals down to the
  servers for the zone's parent, without recursion. It never uses the system's
  resolver, not even to find the nameservers' addresses, so neither split DNS
  nor a resolver's cache affects the answer.

.. code-block:: yaml

   manager:
     dnssec:
       ds_lookup: authoritative

Choose ``authoritative`` when the system's resolver can't be trusted to show
the public parent, for example when internal servers serve the zone or its
parent with split DNS, or when you don't want a cached answer.

``authoritative`` has requirements and limits:

- It needs outbound access to port 53, over UDP and TCP, to servers across the
  internet. Many corporate networks only allow DNS through their own
  resolvers.
- It can't check a zone that's only delegated in internal DNS, because the
  public servers don't know about the delegation. For example,
  ``corp.example.com.`` may be delegated, with a DS, only by an internal
  ``example.com.``. The public servers usually answer NXDOMAIN, and an
  NXDOMAIN from the public parent always fails the lookup rather than
  counting as "no DS". That isn't guaranteed. If public DNS has any name at
  or below the zone, such as an A record for ``corp.example.com.`` or
  ``vpn.corp.example.com.``, the public parent answers "no DS" instead, the
  lookup can't tell the two apart, and the safety check passes while the
  internal parent still publishes a DS. For such a zone use
  ``ds_lookup: resolver`` from inside the network, or check by hand and,
  once you've confirmed the DS is gone and its TTL has expired, sync with
  ``--dnssec-force-disable``.
- It doesn't validate the responses with DNSSEC. It trusts the servers that
  it's referred to.
- It only accepts an answer from a server that's authoritative for one of the
  zone's ancestors. Unreachable servers, timeouts, broken referrals, NXDOMAIN
  answers, and answers it can't trust all fail the lookup.

There's no fallback to the system's resolver. A failed lookup refuses to stop
signing, and ``--check-parent`` reports it as failed. A "no DS" answer is the
parent's current answer. Resolvers may still have the old DS cached, so you
still need to wait for its TTL to expire before signing stops.

What a sync does
----------------

Signing changes aren't record changes. They appear in the plan as
``dnssec`` metadata, so a sync can turn signing on or off without changing any
record. For each target that ``enabled`` applies to, the provider reports the
zone's current state and octoDNS plans the operations needed to reach the
configured setting:

- ``enable``: start signing the zone.
- ``withdraw_ds``: ask the parent to remove the zone's DS while the zone stays
  signed. Only providers that can do this plan it.
- ``stop_signing``: stop signing the zone.

By default, octoDNS plans at most one step per sync. To disable signing on a
provider that supports DS withdrawal, one sync plans ``withdraw_ds`` and a
later sync plans ``stop_signing``. While an operation is still running at the
provider, octoDNS logs a warning and plans no signing change for that target.
Run the sync again later. While the provider reports that it still sees a DS
for the zone at its parent, octoDNS holds ``stop_signing`` the same way: it
logs a warning, plans nothing for that target, and the rest of the sync goes
on. A provider module can change this sequence, so check its documentation.

Here's the plan output for a zone that's about to be signed:

.. code-block:: text

   ********************************************************************************
   * dnssec.tests.
   ********************************************************************************
   * signer (DnssecProvider)
   *   Meta:
   { 'dnssec': { 'enabled': True,
                 'operations': ['enable'],
                 'state': { 'can_stop_signing': True,
                            'ds_withdrawal_requested': False,
                            'in_progress': False,
                            'parent_ds_seen': None,
                            'provider_state': None,
                            'signing': False}}}
   Summary: Creates=0, Updates=0, Deletes=0, Existing=0, Meta=True
   ********************************************************************************

``state`` is what the provider reported, and ``operations`` is what the apply
does, in order. A sync that only changes signing reports ``0 total changes``,
because the count covers record changes only.

A provider that can't stop signing, for example one that always signs, can't
honor ``enabled: false``. That target raises an error unless its
``strict_supports`` is ``false``, in which case it logs a warning and leaves
the zone as it is.

Enabling DNSSEC on a zone
-------------------------

#. Set ``dnssec.enabled: true`` on the zone. If the zone has targets that
   shouldn't sign it, list the signing target in ``dnssec.targets``.

#. Check the guardrails, then run a sync and review the plan. It shows
   ``'operations': ['enable']`` for the signing target::

     octodns-validate --config-file=./config/production.yaml
     octodns-sync --config-file=./config/production.yaml

#. Apply the plan::

     octodns-sync --config-file=./config/production.yaml --doit

   After enabling, the provider logs the DS records to publish, for example::

     DnssecProvider DS for dnssec.tests., publish at the parent only once signer's nameservers are the only ones in the zone's delegation: 55648 13 2 7803ae5d237c5397e151b0c362b8dbf49867673bc090764faeaab86f23f379b4

   It logs them only once the provider reports the zone as signing, with no
   DNSSEC operation in progress and no DS withdrawal requested. Many
   providers take a while to finish enabling, so it often logs that the DS
   records aren't ready to publish yet instead, with the reason, for
   example::

     DnssecProvider DS records for dnssec.tests. are not ready to publish at the parent, a DNSSEC operation is in progress; run octodns-dnssec later to get them

   If the provider hasn't generated the keys yet, it logs that they aren't
   available yet instead.

#. Wait for the provider to finish. Run this until the target shows
   ``Signing: yes`` and ``In progress: no``, and lists a DS record for one of
   its keys that has no "don't publish" or "isn't active" annotation. See
   `The octodns-dnssec command`_::

     octodns-dnssec --config-file=./config/production.yaml example.com.

#. Make sure only the signing target's provider's nameservers are in the
   zone's delegation, in the parent's NS records for the zone and in the
   zone's apex NS records. Every nameserver in the delegation has to serve the
   signed zone. If a target left out of ``dnssec.targets`` is in either NS
   set, take it out and wait at least the old NS TTL before you go on.

#. Publish the DS record at the parent, usually through your registrar. If
   octoDNS manages the parent zone, ``--output-format records`` writes the DS
   records as an octoDNS record for the parent zone's YAML file, see
   `Records output`_::

     octodns-dnssec --config-file=./config/production.yaml --output-format records example.com.

   The same cautions apply as for any DS. Only publish it once the signing
   target's nameservers are the only ones in the zone's delegation, see the
   step above. A DS belongs at a delegation point, so the parent zone also
   needs the zone's NS records. If the parent zone already has them, add the
   DS record to the same entry, see `Adding the record to the parent`_. If it
   doesn't have them yet, add them along with the DS, in the same entry.
   Don't publish the DS in the same sync that
   stops signing the zone, octoDNS refuses that sync, see
   `Safety checks before stopping signing`_.

#. Verify it. The DS line shows ``; published at parent`` once the lookup
   finds it::

     octodns-dnssec --config-file=./config/production.yaml --check-parent example.com.

``--check-parent`` makes one live DNS lookup, as set by
`manager.dnssec.ds_lookup`_. By default it goes through the system's recursive
resolver. The answer is that resolver's view of the parent and may come from
its cache, so a recent change may not show yet. A "no DS" answer that comes
from the zone's own side of the delegation instead of the parent's is
reported as a failed lookup, see the limits under the disable checks below.

The octodns-dnssec command
--------------------------

``octodns-dnssec`` reports DNSSEC state, keys, and DS records for zones at
their signing targets. It's read-only: it doesn't plan or apply anything, and
it doesn't load any zone's records.

.. code-block:: text

   octodns-dnssec --config-file CONFIG_FILE
                  [--output-format {text,json,records}] [--check-parent]
                  [zone ...]

``--config-file``
  The main config file. Required.

``--output-format``
  ``text`` (default), ``json``, or ``records``, see `Records output`_.

``--check-parent``
  Look up each zone's DS records at its parent with a live DNS query and
  compare them to the keys. The lookup uses `manager.dnssec.ds_lookup`_.

``zone``
  The zones to report. Each named zone is reported whether or not it sets
  ``dnssec``. With no zones, every zone with ``dnssec.enabled: true`` is
  reported, after dynamic zone configs are expanded.

A zone's signing targets are those in its ``dnssec.targets``, or all of its
targets when there's no list, keeping only targets that support DNSSEC.

Text output
...........

Here's a trimmed report with ``--check-parent``:

.. code-block:: text

   Zone signed.tests.
     dnssec.enabled: true
     Parent DS lookup found 4 DS record(s), one resolver's view, it may be cached
     Target signer
       Signing: yes
       In progress: no
       DS withdrawal requested: no
       Parent DS seen by the provider: unknown
       Can stop signing: yes
       Provider state: ACTIVE
       Key ksk, key tag 55648, algorithm 13, state active
         DNSKEY 257 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==
         signed.tests. IN DS 55648 13 2 939f3308fb288dfbb03dc47f03b7848bb7884acc6edb53d5a6ebbea168564fb9 ; not published at parent
         signed.tests. IN DS 55648 13 1 77d0cfbf10b3b7846430fbb05e452efe36249589 ; at parent
       Key zsk, key tag 55647, algorithm 13, state active
         DNSKEY 256 3 13 GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==
     Parent DS records matching none of these keys:
       signed.tests. IN DS 12345 13 2 cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd
     Parent DS records that can't be checked against these keys:
       signed.tests. IN DS 55648 13 3 efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef

   Zone scoped.tests.
     dnssec.enabled: true
     Parent DS lookup failed: All nameservers failed to answer the query.
     Target signer2
       Signing: unknown
       In progress: yes
       DS withdrawal requested: no
       Parent DS seen by the provider: unknown
       Can stop signing: yes
       No keys reported yet

   Publish a DS record at the parent only when its target is signing the zone, its key is active, and only that target's provider's nameservers are in the zone's delegation, since every nameserver there has to serve the signed zone.

With ``ds_lookup: authoritative`` the lookup line ends ``from the parent's
authoritative servers`` instead of ``one resolver's view, it may be cached``.

octoDNS computes one SHA-256 DS record (digest type 2) for each key whose
DNSKEY has the Zone Key and SEP flags set and isn't revoked, usually the KSK or
CSK. Other keys have no DS. For a key reported only by its DS records, the
report lists the provider's DS records instead, see below. Text after ``;`` on
a DS line explains it:

``published at parent``
  The parent lookup found this DS.

``not published at parent``
  The parent lookup didn't find this DS.

``at parent``
  A DS that the parent publishes for this key, but that octoDNS didn't
  compute, for example one with a different digest type.

``don't publish, the target isn't signing``, ``don't publish, the target's signing state is unknown``, ``don't publish, a DNSSEC operation is in progress``, ``don't publish, DS withdrawal requested``, ``don't publish, the key is retired``, ``don't publish, the key isn't in the zone's DNSKEY set``, ``don't publish, SHA-1 must not be used for a DS``, ``don't publish, digest type 3 isn't suitable for a DS``
  Don't publish this DS at the parent now. Only the first reason that applies
  is shown, the target's state first, then the key's, then the DS's digest
  type. Only SHA-256 (2) and SHA-384 (4) are suitable for a DS, RFC 8624 says
  SHA-1 (1) and GOST (3) must not be used. A SHA-1 DS gets the SHA-1 reason,
  and a DS with any other digest type gets the second digest-type reason,
  which names the type. Only a provider's DS for a key reported only by its
  DS records can have one of these digest types.

``the key isn't active, only publish to pre-publish a rollover``
  The key is in the zone's DNSKEY set but the provider isn't signing with it
  yet.

If getting a target's state or keys fails, for example a provider API error,
the target shows the error in place of its state and keys, and the report
goes on with the other targets and zones. With ``--check-parent``, a parent
DS that matches none of the other targets' keys is then listed as one that
can't be checked, since it may belong to the target that failed::

  Target signer
    Unable to get its DNSSEC details: signer: invalid DNSSEC state for example.com., unknown keys: algo

The published and not-published annotations only appear with
``--check-parent`` and a lookup that succeeded. An ``at parent`` line is what
the parent publishes, so it never gets a reason not to publish.

octoDNS takes the parent's DS records as they are, even one with a digest that
doesn't suit its digest type. A DS in the parent's answer that it can't parse
at all fails that zone's lookup, for example::

  Parent DS lookup failed: unparseable DS at the parent: invalid DS "1 13 99 ", expected key_tag algorithm digest_type digest

Some providers report only a key's DS records, not its DNSKEY. For those keys
the report shows ``DNSKEY not available from the provider`` and lists the
provider's DS records instead of computed ones, with the same annotations.
The key tag and algorithm come from the DS records:

.. code-block:: text

   Key ksk, key tag 55648, algorithm 13, state active
     DNSKEY not available from the provider
     signed.tests. IN DS 55648 13 2 939f3308fb288dfbb03dc47f03b7848bb7884acc6edb53d5a6ebbea168564fb9

With ``--check-parent``, two more sections can follow a zone's targets:

Parent DS records matching none of these keys
  DS records at the parent that octoDNS verified and that refer to none of
  the reported keys, for example a DS left over from an earlier key.

Parent DS records that can't be checked against these keys
  DS records with a digest type that octoDNS can't verify. It can verify
  SHA-1 (1), SHA-256 (2), and SHA-384 (4). For a key without a DNSKEY, a
  parent DS that matches the key's tag and algorithm but uses a digest type
  the provider reported no DS for also lands here.

JSON output
...........

``--output-format json`` writes the same data as one JSON object keyed by
zone name. Each target has ``state``, ``keys``, and ``error``, which is
``null`` unless getting the target's state or keys failed, in which case
``state`` is ``null`` and ``keys`` is empty. Each DNSKEY and DS value
includes its fields and an ``rdata`` string. Each key has ``algorithm`` and
``key_tag``, and its ``dnskey`` is ``null`` when the provider reported only
DS records. Each key's ``parent_ds`` lists the parent's DS records that match
the key, and each zone has ``parent_ds``, ``parent_ds_error``,
``parent_ds_method``, ``parent_ds_unmatched``, and ``parent_ds_unverified``.
``parent_ds_method`` is the `manager.dnssec.ds_lookup`_ setting the lookup
used. These are ``null`` without ``--check-parent``. Each zone also has
``parent_zone``, the zone its DS records are published in, see
`Records output`_, and ``parent_zone_configured``, ``true`` when that zone is
in the config. Here's the DS-only key from above:

.. code-block:: json

   {
     "dnskey": null,
     "key_tag": 55648,
     "algorithm": 13,
     "role": "ksk",
     "state": "active",
     "ds": [
       {
         "key_tag": 55648,
         "algorithm": 13,
         "digest_type": 2,
         "digest": "939f3308fb288dfbb03dc47f03b7848bb7884acc6edb53d5a6ebbea168564fb9",
         "rdata": "55648 13 2 939f3308fb288dfbb03dc47f03b7848bb7884acc6edb53d5a6ebbea168564fb9"
       }
     ],
     "parent_ds": null
   }

See :meth:`octodns.manager.Manager.dnssec_details` for the full structure.

Records output
..............

``--output-format records`` writes each zone's DS records as an octoDNS DS
record for the parent zone's YAML file. Zones are grouped by parent zone, and
each group is a YAML document that starts with ``---`` and comments naming the
parent zone and saying how to add the records, see
`Adding the record to the parent`_. Here's the output for two zones with
different parents:

.. code-block:: yaml

   ---
   # Records for the parent zone example.com.
   # The --- and this group are a complete file only for a parent with no other
   # records. Where the parent has an entry for a name, normally its NS records,
   # make it a list holding both records, not a second entry with the same name.

   # DS records for dnssec.example.com.
   # From target signer, key tag 55648. Publish only once signer's nameservers are
   # the only ones in the zone's delegation.
   dnssec:
     type: DS
     value:
       algorithm: 13
       digest: f619e7c118ec7241ec4090fa707c359cd14df10ef187ea97f674c166bd1832f7
       digest_type: 2
       key_tag: 55648

   ---
   # Records for the parent zone example.net., not in this config
   # The --- and this group are a complete file only for a parent with no other
   # records. Where the parent has an entry for a name, normally its NS records,
   # make it a list holding both records, not a second entry with the same name.

   # DS records for orphan.example.net.
   # From target signer, key tag 55648. Publish only once signer's nameservers are
   # the only ones in the zone's delegation.
   orphan:
     type: DS
     value:
       algorithm: 13
       digest: 730f222c844b6764f272cae4826beb44b07fc22edfec0f7ce901065412eb3e85
       digest_type: 2
       key_tag: 55648

The record's name is the zone's name relative to its parent zone. The parent
zone is the closest enclosing zone in the config, after dynamic zone configs
are expanded, so ``a.b.example.com.`` gets the name ``a.b`` when
``example.com.`` is configured and ``b.example.com.`` isn't. When no enclosing
zone is configured, the parent zone is the zone's immediate parent, ``.`` for
a top-level domain, and the comment naming the parent zone, the group's first
line after ``---``, ends ``not in this config``. An
internationalized name is written in its UTF-8 form, as ``YamlProvider``
writes record names.

Groups are in parent zone name order, and within a group the records are in
octoDNS's default natural order. A group always starts with ``---``, even when
the output has only one. A group is a complete zone file only for a parent
zone with no other records. For a parent whose ``YamlProvider`` sets
``order_mode: simple``, reorder the records to match. The root zone's group,
``.``, for top-level domains, is for information only: octoDNS doesn't manage
the root zone, so the group can't be loaded as an octoDNS zone. Its DS
records go to the TLD's registry.

The record has a ``value`` for one DS and ``values`` for several, in the
order a zone file has them. It has no ``ttl``, so the parent zone's default
TTL applies. Add a ``ttl`` if the parent zone needs a different one.

The record only holds DS records that are fine to publish, those with no
reason not to in the text output. Every other DS is listed in a comment with
its reason, using the same wording as the text output:

.. code-block:: yaml

   # DS records for a.b.example.com.
   # From target signer, key tags 3000, 55648. Publish only once signer's
   # nameservers are the only ones in the zone's delegation.
   # not included: 2000 13 2 3333333333333333333333333333333333333333333333333333333333333333 don't publish, the key is retired
   # not included: 3000 13 1 1111111111111111111111111111111111111111 don't publish, SHA-1 must not be used for a DS
   a.b:
     type: DS
     values:
     - algorithm: 13
       digest: '2222222222222222222222222222222222222222222222222222222222222222'
       digest_type: 2
       key_tag: 3000
     - algorithm: 13
       digest: 96ecb40269d0afcba7ac7f9e3887a182d8b92c1adca0eb5232bad9c7b257e0ec
       digest_type: 2
       key_tag: 55648

A zone with nothing to publish gets comments only, in its parent's group,
saying why: no signing targets, a target whose details couldn't be read, with
the error, a target with no keys yet, a target whose keys have no DS record,
or the reason for each DS:

.. code-block:: yaml

   # DS records for nosigner.example.com.
   # Nothing to publish.
   # No signing targets.

   # DS records for pending.example.com.
   # Nothing to publish.
   # not included: 55648 13 2 6f3a1b9f543d62f724f068084f4fe6cc8f4398a3bc39201ca63c11b693883667 don't publish, the target isn't signing

Only keys with the SEP flag, usually the KSK or CSK, get a DS record. A target
that reports keys but none with a DS, for example only zone-signing keys, gets
a note naming it, also when another target has DS records:

.. code-block:: yaml

   # DS records for dnssec.example.com.
   # Nothing to publish.
   # Target signer: reported 1 key(s), none with a DS record (only keys with the
   # SEP flag, key-signing keys, get one).

A zone with several signing targets never gets a record, even when the
targets report the same DS records: matching DS records don't show that the
targets serve the same signed zone, for example targets that share a KSK but
have their own ZSKs. octoDNS doesn't support signing a zone at several
providers, and by default a sync of such a zone with ``enabled: true`` fails,
see `manager.dnssec.strict`_. The
zone gets comments only: a ``No record`` comment saying so, each target's DS
records that would be fine to publish, naming the target, then the other notes
and the DS records that aren't included, each naming its target. It gets the
``No record`` comment, not ``Nothing to publish``, even when no target has a
DS to publish:

.. code-block:: yaml

   # DS records for dnssec.example.com.
   # No record: the zone has several signing targets. octoDNS doesn't support
   # signing a zone at several providers, name the one signing provider in the
   # zone's dnssec.targets.
   # would publish, target signer: 55648 13 2 f619e7c118ec7241ec4090fa707c359cd14df10ef187ea97f674c166bd1832f7
   # would publish, target second: 55648 13 2 f619e7c118ec7241ec4090fa707c359cd14df10ef187ea97f674c166bd1832f7
   # not included, target third: 4000 13 2 4444444444444444444444444444444444444444444444444444444444444444 don't publish, the target isn't signing

With ``--check-parent``, a zone with no record, whether it has several targets
or nothing to publish, lists the parent's DS records for its keys that aren't
on any target's list of DS records to publish as ``at parent, not listed as fine to publish``.

With ``--check-parent``, comments add what the parent lookup found: which of
the record's DS records are ``published at parent`` or ``not published at
parent``, the parent's DS records for a reported key that aren't in the record,
and the parent's DS records that match none of the keys or can't be checked
against them. The record is the same either way:

.. code-block:: yaml

   # DS records for dnssec.example.com.
   # From target signer, key tag 55648. Publish only once signer's nameservers are
   # the only ones in the zone's delegation.
   # Parent DS lookup found 4 DS record(s), one resolver's view, it may be cached
   # published at parent: 55648 13 2 f619e7c118ec7241ec4090fa707c359cd14df10ef187ea97f674c166bd1832f7
   # at parent, not in this record: 55648 13 1 b4a76b6e9f14a3e13d16d495511c240227017063
   # Parent DS records matching none of these keys:
   #   12345 13 2 cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd
   # Parent DS records that can't be checked against these keys:
   #   55648 13 3 efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
   dnssec:
     type: DS
     value:
       algorithm: 13
       digest: f619e7c118ec7241ec4090fa707c359cd14df10ef187ea97f674c166bd1832f7
       digest_type: 2
       key_tag: 55648

If the lookup failed, a ``Parent DS lookup failed`` comment gives the error.

Text that comes from a provider, such as an error message, is made safe for a
comment: line breaks and other whitespace become spaces and other characters
that aren't printable are written as backslash escapes, such as ``\x1b``.

Adding the record to the parent
,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,

The parent zone's YAML file normally already has an entry for the zone's
name, holding its NS records. Don't paste the record below it as a second
entry with the same name: YAML keeps only the last of two entries with the
same name, so the NS records would be dropped and the next sync would delete
the delegation. Pasting a group's ``---`` into a file that already has records
makes the file fail to load. Instead, make the existing entry a list that
holds both records:

.. code-block:: yaml

   dnssec:
     - type: DS
       value:
         algorithm: 13
         digest: f619e7c118ec7241ec4090fa707c359cd14df10ef187ea97f674c166bd1832f7
         digest_type: 2
         key_tag: 55648
     - type: NS
       values:
         - ns1.example.net.
         - ns2.example.net.

If the entry already holds a DS record, edit that one record in place rather
than adding a second entry or a second DS record. The output lists only the
DS records that are fine to publish now, so a DS at the parent that's missing
from it isn't a recommendation to remove it: during a key rollover the parent
can still need the DS of a key that the output holds back, such as a
pre-published key or the old key. Add the output's values to the record's
existing ``value`` or ``values``, and only remove an old value as the
provider's key rollover timing says, once the old key is no longer in use.
Only paste a whole group, with its ``---``, as the file of a parent zone that
has no other records.

Exit status
...........

``octodns-dnssec`` exits with ``0`` when it prints the report. With
``--check-parent``, it prints the report and then exits with ``1`` if any
zone's parent DS lookup failed, including one with a DS it can't parse. With
or without ``--check-parent``, it prints the report and then exits with ``1``
if getting any target's state or keys failed. A config error stops the
command with a non-zero status. DS records that don't match, or aren't
published, don't change the exit status.

Disabling DNSSEC
----------------

.. warning::

   Remove the DS at the parent before you stop signing. A validating resolver
   that has the DS cached expects signatures. If the zone stops being signed
   before the cached DS expires, the resolver treats the zone as bogus and
   your zone stops resolving for its users.

#. Remove the zone's DS records at the parent, usually through your
   registrar. If octoDNS manages the parent zone, remove the DS there and sync
   that change on its own, before you disable signing in a later sync.

#. Confirm they're gone at the parent and wait at least the DS record's TTL.

#. Optional: check the parent. The report shows
   ``Parent DS lookup found 0 DS record(s)`` once the resolver no longer sees
   them::

     octodns-dnssec --config-file=./config/production.yaml --check-parent example.com.

#. Set ``dnssec.enabled: false`` on the zone.

#. Run a sync and review the plan, then apply it::

     octodns-sync --config-file=./config/production.yaml
     octodns-sync --config-file=./config/production.yaml --doit

   On a provider that supports DS withdrawal, the first sync plans
   ``withdraw_ds`` and you run the sync again later to plan ``stop_signing``.
   While the provider still sees the DS at the parent, those later syncs
   plan nothing for the zone and log a warning like this, and the rest of
   each sync is applied as usual::

     Not stopping DNSSEC signing for example.com., the provider still sees a DS for the zone at its parent; signing will stop in a later sync once the DS is removed there and the provider no longer sees it, nothing in octoDNS overrides this

   The hold lasts for as long as the provider reports the DS, and nothing in
   octoDNS overrides it. ``octodns-dnssec`` shows what the provider reports
   in its ``Parent DS seen by the provider`` line. Once that's no longer
   ``yes``, a sync plans ``stop_signing``. If it stays ``yes`` after you've
   confirmed the DS is gone from the parent and its TTL has passed, the
   provider's view is out of date and has to be resolved with the provider,
   see its module's documentation. A provider without DS withdrawal that
   reports a DS at the parent holds ``stop_signing`` the same way.

Safety checks before stopping signing
.....................................

Before any plan applies, octoDNS checks each zone that has a planned
``stop_signing`` operation. It refuses the whole sync if any of these is
true:

- Another plan in the same sync creates or updates the zone's DS record, for
  example in a parent zone that octoDNS also manages.
- Another plan in the same sync deletes the zone's DS record. Child zones'
  plans apply before their parents', so signing would stop before the DS is
  removed, without waiting for its TTL to expire. Sync the DS removal first,
  wait at least the DS record's TTL, then disable signing in a later sync.
- The provider of a target that stops signing reports a DS at the parent,
  ``parent_ds_seen`` in the plan's state. octoDNS refuses without making a
  DNS query. By default a provider that reports a DS doesn't plan
  ``stop_signing`` at all, it holds it with a warning, see the runbook above,
  so this only refuses a provider module that plans its own sequence.
- A live DNS query for the zone's DS records finds one, or fails. A failed
  lookup is refused because it can't rule out a DS at the parent. A "no DS"
  answer that didn't come from the parent's side of the delegation counts as
  a failed lookup, see the limits below.

These checks also run without ``--doit``, so a dry run shows the refusal. The
error looks like this::

  octodns.provider.plan.DnssecDisableUnsafe: [example.tests.] Stopping DNSSEC signing is unsafe, a DS lookup still finds DS records for it at its parent: 55648 13 2 939f3308fb288dfbb03dc47f03b7848bb7884acc6edb53d5a6ebbea168564fb9. Signing must stay enabled while a DS record exists at the parent or validating resolvers will treat the zone as bogus. An empty DS lookup doesn't prove removal, resolvers may still have the records cached: remove the DS records at the registrar/parent, confirm they are gone there, and wait for their TTL to expire before signing stops. Pass --dnssec-force-disable (force_dnssec_disable=True) to skip these checks

The checks have limits. By default the DNS query uses the system's recursive
resolver, so an empty answer is one resolver's view and may come from its
cache. With ``ds_lookup: authoritative`` it's the parent's authoritative
servers' current answer, see `manager.dnssec.ds_lookup`_. Either way, it
doesn't prove that the old DS TTL has expired for other resolvers. You still need to confirm the removal at the
parent and wait out the TTL. ``enable`` and ``withdraw_ds`` aren't checked.

octoDNS only accepts a "no DS" answer when its authority section holds the
SOA record of one of the zone's ancestors, which shows the answer came from
the parent's side of the delegation. With split DNS, the system's resolver
may send the query to an internal server that's authoritative for the zone
itself. That server answers from the zone's own side, with no DS and the
zone's own SOA record, whatever the public parent publishes. octoDNS treats
that answer, or one without an SOA record, as a failed lookup and refuses to
stop signing::

  octodns.provider.plan.DnssecDisableUnsafe: [example.tests.] Stopping DNSSEC signing is unsafe, the safety check couldn't look for DS records at its parent, the DS lookup failed: the answer with no DS records came from the child side of the delegation, its authority section has the SOA of example.tests. rather than the parent's, e.g. from a server authoritative for the zone with split DNS. ...

Set ``manager.dnssec.ds_lookup`` to ``authoritative`` so the check asks the
public parent's servers directly, see `manager.dnssec.ds_lookup`_. If that
isn't possible, check the parent from a resolver that sees the public DNS.
Once you've confirmed that the DS is gone there and its TTL has expired, sync
with ``--dnssec-force-disable``.

``--dnssec-force-disable``
..........................

``octodns-sync --dnssec-force-disable`` skips all of these checks and logs a warning
for each target that stops signing. ``--force`` doesn't skip them. Neither
overrides a provider that holds ``stop_signing`` because it still sees a DS at
the parent, since the provider itself reports the DS.

Use it only when you've confirmed that no DS exists at the parent and the
check still refuses, for example when the system's resolver can't answer DS
queries for the zone, or answers them from the zone's own side with split
DNS. If a DS is still published, or still cached, the zone
fails validation as soon as signing stops.

Re-enabling later
.................

Disabling signing and enabling it again generates new keys at most providers,
but this depends on the provider. Before you publish a DS after re-enabling,
run ``octodns-dnssec`` and publish the DS it reports, replacing any DS you
saved earlier::

  octodns-dnssec --config-file=./config/production.yaml example.com.

Moving a signed zone to another provider
----------------------------------------

Two independent signers can't serve a zone at the same time, and multi-signer
migration isn't supported yet. The supported path goes through a window where
the zone is unsigned (insecure):

#. Add the new provider to the zone's ``targets`` and scope ``dnssec`` to the
   old one, so the new provider gets the zone's records only. Don't add its
   nameservers to the delegation yet:

   .. code-block:: yaml

      zones:
        example.com.:
          sources:
            - config
          targets:
            - old
            - new
          dnssec:
            enabled: true
            targets:
              - old

#. Remove the old DS at the parent and wait at least its TTL.

#. Stop signing at the old provider:

   .. code-block:: yaml

      dnssec:
        enabled: false
        targets:
          - old

   Sync. The safety checks in `Disabling DNSSEC`_ apply. Stopping can take
   more than one sync: an operation still in progress at the provider defers
   the next step, DS withdrawal is a separate step from stopping signing, and
   while ``old``'s provider still sees a DS at the parent it holds
   ``stop_signing`` with a warning, for as long as this shows
   ``Parent DS seen by the provider: yes`` for ``old``. Repeat the sync until
   it shows ``Signing: no`` for ``old`` before you go on::

     octodns-dnssec --config-file=./config/production.yaml example.com.

#. Move the zone's delegation to the new provider: replace the old provider's
   nameservers with the new provider's in the parent's NS records for the
   zone, usually through your registrar, and in the zone's apex NS records.
   If octoDNS manages the zone's root NS record, update it in your config and
   sync. Wait at least the old NS TTL.

#. Start signing at the new provider:

   .. code-block:: yaml

      dnssec:
        enabled: true
        targets:
          - new

   Sync.

#. Before you publish the new DS, make sure the old provider's nameservers
   are out of the delegation, at the parent and in the zone's apex NS
   records, and that the old NS TTL has passed. Then get the new DS and
   publish it at the parent, as in `Enabling DNSSEC on a zone`_::

     octodns-dnssec --config-file=./config/production.yaml example.com.

The config from step 5 on no longer lists ``old`` in ``dnssec.targets``, so
octoDNS stops managing its signing. It doesn't stop signing there. That's why
step 3 turns signing off at ``old`` explicitly first. Without a
``dnssec.targets`` list, both providers would be active signers and the
guardrails would refuse the config. Once ``old`` no longer needs the zone,
remove it from the zone's ``targets``.

Processors
----------

DNSSEC operations travel in ``plan.meta``.
:attr:`Plan.dnssec_meta <octodns.provider.plan.Plan.dnssec_meta>` returns just
those operations, and only when the zone configures ``dnssec.enabled``. A
processor that implements ``process_plan`` must keep ``plan.dnssec_meta`` when
it builds a new plan, and must not drop a plan that has ``plan.dnssec_meta``
but no record changes. Whether to keep any other meta is up to the processor.
The built-in ownership and meta processors keep only ``plan.dnssec_meta``, so
syncs that don't configure DNSSEC behave as they did before. See
:meth:`octodns.processor.base.BaseProcessor.process_plan`.

For provider authors
--------------------

This section describes what a provider implements to support DNSSEC. The API
docs for :class:`octodns.provider.base.BaseProvider` have the details.

Flags
.....

Set these class attributes:

- ``SUPPORTS_DNSSEC = True``: the provider can turn signing on and off and
  report keys. Required.
- ``SUPPORTS_DNSSEC_DS_WITHDRAWAL = True``: the provider can ask the parent to
  remove the zone's DS while it keeps signing, for example because it's also
  the registrar. Optional.

``SUPPORTS_DNSSEC_MULTI_SIGNER`` is reserved for multi-signer support. Leave
it unset.

Hooks
.....

:meth:`~octodns.provider.base.BaseProvider._dnssec_state`
  Required. Returns a dict of observed facts about the zone at the provider.
  It must never depend on the zone's desired ``dnssec`` config. octoDNS calls
  it during planning only when the zone sets ``enabled`` and this target is
  active, from ``_dnssec_log_ds`` after ``enable``, and when
  ``octodns-dnssec`` reports the zone. The zone you get may have no records,
  so look it up by name. Keys:

  - ``signing``: ``True``, ``False``, or ``None`` when the provider can't
    tell. Required. A zone that doesn't exist yet is ``False``. While it's
    ``None``, octoDNS plans the configured operation again on every sync, so
    it suits a transient failure state. It isn't a way to say "leave this
    zone alone".
  - ``ds_withdrawal_requested``: ``True`` or ``False``. Default ``False``.
  - ``parent_ds_seen``: the provider's own view of whether the parent has a
    DS, ``True``, ``False``, or ``None``. Default ``None``. While it's
    ``True``, the default operations hold ``stop_signing``: each sync logs a
    warning and plans nothing for the zone, and ``--dnssec-force-disable``
    doesn't override it. Report ``True`` only from data your provider
    trusts, and say in your docs that a disable waits while it's ``True``.
  - ``in_progress``: ``True`` while a DNSSEC operation is running at the
    provider. Default ``False``. Map your provider's real pending operations
    onto it. octoDNS plans nothing for the zone while it's set, not even a
    disable, so make sure it can't stay ``True`` forever.
  - ``can_stop_signing``: ``False`` only when the zone is signed, or will be
    signed when it's created, and the provider can't turn signing off.
    Default ``True``.
  - ``provider_state``: the provider's raw status, for display. Default
    ``None``.

  Unknown keys and wrong types raise a ``ProviderException``.

  Don't raise for a zone your provider can never sign, such as an alias or
  linked zone type or a private zone. Report ``signing: False`` for it, and
  refuse ``enabled: true`` in ``_process_desired_zone`` with
  ``supports_warn_or_except``, clearing ``desired.dnssec``, so that
  ``enabled: false`` and ``octodns-dnssec`` keep working.

  Don't raise for a provider status you don't recognize either. Log a warning
  and report ``signing: None`` with ``in_progress: True``, so the sync plans
  nothing for that zone and goes on with the others.

:meth:`~octodns.provider.base.BaseProvider._dnssec_operations`
  Optional. Turns the normalized state and the desired ``enabled`` value into
  an ordered list of operations. The default plans nothing while
  ``in_progress`` is set, ``enable`` unless the zone is signed without a
  pending withdrawal, and when disabling, ``withdraw_ds`` first if the
  provider supports it and then ``stop_signing``, one step per sync. It
  holds ``stop_signing`` while ``parent_ds_seen`` is ``True``. Override it
  only when your provider needs a different sequence.

  A provider-side precondition for enabling, such as a server capability or
  a key reference missing from your provider's config, belongs in an
  override that calls ``super()._dnssec_operations(...)`` and raises a
  ``ProviderException`` when ``enable`` is in the result. Don't re-derive
  the default's logic elsewhere.

:meth:`~octodns.provider.base.BaseProvider._dnssec_keys`
  Required. Returns a list of the provider's own keys for the zone, the ones
  it signs with or publishes, each a dict with:

  - ``dnskey``: a :class:`~octodns.record.dnskey.DnskeyValue`, a dict with
    ``flags``, ``protocol``, ``algorithm``, and ``public_key``, or DNSKEY
    presentation text such as ``257 3 13 <base64>``.
  - ``ds``: a non-empty list of the key's DS records, each a
    :class:`~octodns.record.ds.DsValue`, a dict with ``key_tag``,
    ``algorithm``, ``digest_type``, and ``digest``, or DS presentation text
    such as ``55648 13 2 <hex>``.
  - ``role``: ``ksk``, ``zsk``, or ``csk``. Optional; inferred from the flags
    when missing, ``ksk`` for a key without a ``dnskey``. A key without a
    ``dnskey`` can't be ``zsk``.
  - ``state``: a :class:`~octodns.provider.base.DnssecKeyState` member or its
    plain string value, ``'active'`` for example. Both are accepted, and
    ``dnssec_keys`` returns members. Optional, but set it whenever your API
    can tell. Leave it out only when every key you report is in the zone's
    DNSKEY set. The states are:

    - ``DnssecKeyState.ACTIVE``: in the zone's DNSKEY set and used for signing.
    - ``DnssecKeyState.PUBLISHED``: in the DNSKEY set but not used for signing yet, for
      example pre-published for a rollover or a standby key.
    - ``DnssecKeyState.RETIRED``: no longer used for signing and on its way out, whether or
      not it's still in the DNSKEY set.
    - ``DnssecKeyState.UNPUBLISHED``: held by the provider but not in the zone's DNSKEY set,
      whether or not the provider signs with it. Use this, not a missing
      state, for a key your API says isn't published.

    When your API only says a key is inactive and can't tell a pre-published
    key from a leftover one, use ``RETIRED``.

  The DS to publish at the parent is that of an ``active`` key, or one without
  a state. A ``published`` key's DS is only for pre-publishing a rollover. A
  ``retired`` or ``unpublished`` key's DS must not be published, and octoDNS
  doesn't log it for publishing.

  Each key needs a ``dnskey``, a ``ds``, or both. Supply the ``dnskey``
  whenever your API has it: octoDNS computes the key tag and DS from it. If
  your API has only DS records for a key, supply ``ds`` alone; its records
  must all share one key tag and algorithm. You can also supply ``ds``
  alongside a ``dnskey`` so octoDNS checks its computation against yours:
  each DS with a digest type octoDNS can verify must match the DNSKEY, or
  ``dnssec_keys`` raises a ``ProviderException``. Others are ignored.

  Each DS's digest must suit its digest type: 40 hex characters for SHA-1
  (1), 64 for SHA-256 (2), 96 for SHA-384 (4), and an even number for any
  other. Digest type 0 is reserved. An invalid DS raises a
  ``ProviderException``.

  octoDNS can't check a DS-only key's flags, so it treats the key's DS as one
  to publish. Leave out DS-only keys that a DS at the parent shouldn't refer
  to, such as a revoked key. ``role`` is the only other signal octoDNS has, so
  a DS-only key with ``role: zsk`` raises a ``ProviderException``: a DS doesn't
  refer to a ZSK. octoDNS reports a DS-only key's DS records with a digest
  type other than SHA-256 or SHA-384, but doesn't log them for publishing,
  and logs a warning for a key that has only such DS records.
  ``octodns-dnssec`` marks them ``don't publish``, see
  `The octodns-dnssec command`_.

  Leave out key tags, octoDNS works them out. Leave out a key whose public key
  or DS isn't available yet, DNSKEYs imported from other signers, and DS
  records that merely exist at the registry. Return no keys for a zone that
  isn't signing. Any other dict key raises a ``ProviderException``, so
  private key material never passes through. Callers use
  :meth:`~octodns.provider.base.BaseProvider.dnssec_keys`, which validates
  and normalizes the result.

If your provider overrides ``_plan_meta``, merge
``self._plan_dnssec_meta(desired)`` into what it returns.

Applying operations
...................

In ``_apply``, read the operations from
:attr:`Plan.dnssec_meta <octodns.provider.plan.Plan.dnssec_meta>` rather than
``plan.meta`` directly:

.. code-block:: python

   dnssec_meta = getattr(plan, 'dnssec_meta', None)

When ``dnssec_meta`` isn't ``None``, run each operation in
``dnssec_meta['dnssec']['operations']`` in order. ``getattr`` keeps your
provider working on octoDNS releases without the property, which never plan
DNSSEC. ``dnssec_meta`` is ``None`` unless the desired zone sets a boolean
``dnssec.enabled`` and there are operations, so your provider acts on exactly
what core's processors and disable checks see. The operations are
:class:`~octodns.provider.base.DnssecOperation` members, ``str`` values that
compare equal to plain strings such as ``'enable'``. A plan may carry
operations with no record changes. If ``plan.exists`` is ``False``, create
the zone before you enable signing.

Apply the record changes, and any side effects that go with them such as
notifying secondaries, before the DNSSEC operations: a failed operation
leaves the record changes applied. If your provider declines an operation at
apply time, it may skip it with a warning. The next sync plans it again.

After ``enable``, call
:meth:`~octodns.provider.base.BaseProvider._dnssec_log_ds` to log the DS
records for the operator. It never raises. It asks
:meth:`~octodns.provider.base.BaseProvider._dnssec_state` for the zone's state
first and logs no DS records unless the zone is signing, with no operation in
progress and no DS withdrawal requested. It logs why they aren't ready
instead. It skips DS records with a digest type other than SHA-256 or
SHA-384, and logs a warning instead for a key that has only such DS records.

Provider-specific constraints while signing, such as a TTL cap, belong in
``_process_desired_zone``. By the time it runs, ``desired.dnssec`` is already
scoped to this target: it's empty when the zone's ``dnssec.targets`` doesn't
list the target.

Skeleton
........

``self._client`` and its methods stand in for your provider's API client.

.. code-block:: python

   from logging import getLogger

   from octodns.provider.base import (
       BaseProvider,
       DnssecKeyState,
       DnssecOperation,
   )


   class ExampleProvider(BaseProvider):
       SUPPORTS_GEO = False
       SUPPORTS = {'A', 'AAAA', 'CNAME', 'MX', 'TXT'}
       SUPPORTS_DNSSEC = True

       def __init__(self, id, *args, **kwargs):
           self.log = getLogger(f'ExampleProvider[{id}]')
           super().__init__(id, *args, **kwargs)
           self._client = ...

       def populate(self, zone, target=False, lenient=False):
           ...

       def _dnssec_state(self, zone):
           status = self._client.dnssec_status(zone.name)
           if status is None:
               # the zone doesn't exist yet
               return {'signing': False}
           return {
               'signing': status['enabled'],
               'in_progress': status['pending'],
               'provider_state': status['status'],
           }

       # the API's key statuses, INACTIVE can't tell a pre-published key
       # from a leftover one, so it's retired. Plain strings such as
       # 'active' work here too
       KEY_STATES = {
           'ACTIVE': DnssecKeyState.ACTIVE,
           'STANDBY': DnssecKeyState.PUBLISHED,
           'RETIRING': DnssecKeyState.RETIRED,
           'INACTIVE': DnssecKeyState.RETIRED,
       }

       def _dnssec_keys(self, zone):
           keys = []
           for key in self._client.dnssec_keys(zone.name):
               # keys still being generated have no public key yet
               if not key.get('dnskey'):
                   continue
               entry = {'dnskey': key['dnskey']}
               if key['status'] in self.KEY_STATES:
                   entry['state'] = self.KEY_STATES[key['status']]
               keys.append(entry)
           return keys

       def _apply(self, plan):
           desired = plan.desired
           # create the zone if plan.exists is False, then apply plan.changes,
           # all before the DNSSEC operations
           ...
           dnssec_meta = getattr(plan, 'dnssec_meta', None)
           if dnssec_meta is None:
               return
           for operation in dnssec_meta['dnssec']['operations']:
               if operation == DnssecOperation.ENABLE:
                   self._client.enable_dnssec(desired.name)
                   self._dnssec_log_ds(desired)
               elif operation == DnssecOperation.STOP_SIGNING:
                   self._client.disable_dnssec(desired.name)
