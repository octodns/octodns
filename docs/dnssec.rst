.. _dnssec:

DNSSEC
======

Overview and scope
------------------

octoDNS can turn DNSSEC signing on and off for a zone at the providers that
serve it, and report the zone's signing keys and the DS records to publish for
them. The provider generates and holds the keys. octoDNS never handles private
key material.

New to DNSSEC? `What the words mean`_ explains the terms this page uses, such
as DS record, DNSKEY, KSK, delegation and bogus.

octoDNS doesn't do the following:

- It never publishes or removes the DS at the parent or registrar for you.
  You do that yourself, with the DS records that octoDNS reports.
- It doesn't manage keys or key rollovers. The provider does.
- It doesn't support multi-signer DNSSEC, where several providers sign the
  same zone. A zone can have at most one signing target.

Only providers whose module sets ``SUPPORTS_DNSSEC`` can sign a zone. Provider
support ships separately in each provider module, so check your provider's
documentation to see whether it supports DNSSEC.

What the words mean
-------------------

Parent
  The zone one level up that delegates to your zone, for example ``com.`` for
  ``example.com.``. You usually change the parent's data for your zone through
  your registrar.

Delegation
  The NS records in the parent that name the nameservers serving your zone.
  Your zone also has its own NS records at its apex, which should list the
  same nameservers. Resolvers may use either list.

DNSKEY record
  One of your zone's public keys. Your zone's own nameservers serve the
  DNSKEY records, the provider creates them and keeps the private keys.

KSK, ZSK and CSK
  The key signing key (KSK) signs the zone's set of DNSKEY records, and the
  DS record at the parent refers to it. The zone signing key (ZSK) signs the
  rest of the zone's records. Some providers use a single combined signing
  key (CSK) for both. A KSK or CSK has the SEP (Secure Entry Point) flag set,
  flags ``257``, a ZSK doesn't, flags ``256``.

Key tag
  A number computed from a key, used to tell keys apart, for example in a DS
  record. It isn't unique, two keys can share one.

RRSIG record (signature)
  A signature over a set of records, made with one of the zone's private
  keys. Each signature is valid from its inception time to its expiration
  time, and the provider signs again before it expires.

DS record
  A record in the parent that holds a digest of one of your zone's keys,
  usually the KSK. It tells validating resolvers that your zone is signed and
  which key to trust. The digest type says how the digest was made: SHA-256
  (2) or SHA-384 (4) should be used, SHA-1 (1) no longer should.

Chain of trust
  The link a validating resolver follows: the parent's DS record vouches for
  one of the zone's keys, that key signs the zone's DNSKEY records, and those
  keys sign the zone's other records.

Validating resolver
  A DNS resolver that checks DNSSEC signatures. A large share of internet
  users are behind one.

Secure, insecure and bogus
  How a validating resolver sees a zone. Secure: the chain of trust from the
  parent checks out, answers are accepted. Insecure: there's no DS record at
  the parent, so answers are accepted without checking, which is how every
  unsigned zone works. Bogus: there's a DS record at the parent but the chain
  of trust is broken, for example the zone isn't served signed, the
  signatures don't check out or have expired, so the resolver refuses the
  answers and the zone stops resolving for its users.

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
``octodns-dnssec --check-parent``. ``octodns-dnssec --verify`` uses it to
find the zone's delegation and nameservers as well, see
`Checking a zone with --verify`_. It takes one of these values:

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
   available yet instead. A key using RSASHA1 (algorithm 5) or
   RSASHA1-NSEC3-SHA1 (7) gets a warning in place of its DS records, RFC 9905
   says DS records mustn't be created for them.

#. Wait for the provider to finish. Run this until the target shows
   ``Signing: yes`` and ``In progress: no``, and lists a DS record for one of
   its keys that has no "don't publish" or "isn't active" annotation. See
   `The octodns-dnssec command`_::

     octodns-dnssec --config-file=./config/production.yaml example.com.

#. Make sure the zone is delegated: the parent zone has NS records for it,
   and only the signing target's provider's nameservers are in the zone's
   delegation, in the parent's NS records for the zone and in the zone's apex
   NS records. A zone that's a subdomain of another zone you manage needs
   those NS records in the parent zone too, add them before anything else. Every nameserver in the delegation has to serve the
   signed zone. If a target left out of ``dnssec.targets`` is in either NS
   set, take it out and wait at least the old NS TTL before you go on.

#. Check the served zone before you publish the DS, see
   `Checking a zone with --verify`_. The verdict should be ``Signed, but not
   validated yet``, with no problems or warnings. ``Not delegated`` means
   the parent has no NS records for the zone yet. A warning that some
   nameservers serve the zone unsigned, or that the delegation doesn't match
   the zone's NS records, means the step above isn't done yet::

     octodns-dnssec --config-file=./config/production.yaml --verify example.com.

#. Publish the DS record at the parent, usually through your registrar. If
   octoDNS manages the parent zone, ``--output-format records`` writes the DS
   records as an octoDNS record to paste into the parent zone's YAML file, see
   `Records output`_::

     octodns-dnssec --config-file=./config/production.yaml --output-format records example.com.

   The same cautions apply as for any DS. Only publish it once the signing
   target's nameservers are the only ones in the zone's delegation, see the
   step above. A DS belongs at a delegation point: the NS records for the
   zone must be in the parent zone first, next to where the DS goes, or the
   DS has no effect and resolvers keep answering from the parent zone. Don't publish the DS in the same sync that
   stops signing the zone, octoDNS refuses that sync, see
   `Safety checks before stopping signing`_.

#. Verify it. The DS line shows ``; published at parent`` once the lookup
   finds it, and the verdict is ``Secure`` once the chain of trust checks
   out::

     octodns-dnssec --config-file=./config/production.yaml --verify example.com.

   A problem here, for example a DS that matches none of the served keys,
   makes the zone bogus for validating resolvers. Fix it, or remove the DS
   at the parent, straight away.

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
                  [--verify] [zone ...]

``--config-file``
  The main config file. Required.

``--output-format``
  ``text`` (default), ``json``, or ``records``, see `Records output`_.

``--check-parent``
  Look up each zone's DS records at its parent with a live DNS query and
  compare them to the keys. The lookup uses `manager.dnssec.ds_lookup`_.

``--verify``
  Check each zone with live DNS queries, its delegation, each of its
  nameservers, the keys and signatures they serve, and the parent's DS
  records against all of them, and explain the result, see
  `Checking a zone with --verify`_. Implies ``--check-parent``.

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
       Parent DS seen by the provider: not reported by signer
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
     Parent DS records that can't be checked against these keys from the provider's data alone:
       signed.tests. IN DS 55648 13 3 efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef

   Zone scoped.tests.
     dnssec.enabled: true
     Parent DS lookup failed: All nameservers failed to answer the query.
     Target signer2
       Signing: unknown
       In progress: yes
       DS withdrawal requested: no
       Parent DS seen by the provider: not reported by signer2
       Can stop signing: yes
       No keys reported yet

   Publish a DS record at the parent only when its target is signing the zone, its key is active, and only that target's provider's nameservers are in the zone's delegation, since every nameserver there has to serve the signed zone.

``not reported by signer`` means the provider doesn't report whether it sees
a DS at the parent. A key's state reads ``state not reported by`` its target
when the provider doesn't report it. ``unknown`` is what the provider
reported, for example a signing state it can't tell. Without
``--check-parent`` or ``--verify`` the report ends with a line saying the
parent and the served zone weren't checked.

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
  compute, for example one with a different digest type. Under ``--verify``
  also one that only matches the key through the served DNSKEY, when the
  provider only reports the key by DS records of other digest types.

``don't publish, the target isn't signing``, ``don't publish, the target's signing state is unknown``, ``don't publish, a DNSSEC operation is in progress``, ``don't publish, DS withdrawal requested``, ``don't publish, the key is retired``, ``don't publish, the key isn't in the zone's DNSKEY set``, ``don't publish, RSASHA1 (algorithm 5) must not be used for a DS``, ``don't publish, RSASHA1-NSEC3-SHA1 (algorithm 7) must not be used for a DS``, ``don't publish, SHA-1 must not be used for a DS``, ``don't publish, digest type 3 isn't suitable for a DS``
  Don't publish this DS at the parent now. Only the first reason that applies
  is shown, the target's state first, then the key's, then the key's
  algorithm, then the DS's digest type. RFC 9905 says DS records mustn't be
  created for the SHA-1 signing algorithms, RSASHA1 (5) and
  RSASHA1-NSEC3-SHA1 (7), whatever their digest type. Only SHA-256 (2) and SHA-384 (4) are suitable for a DS, RFC 8624 says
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

Parent DS records that can't be checked against these keys from the provider's data alone
  DS records with a key's tag and algorithm and a digest type that octoDNS
  can't verify, from what the provider reports; ``--verify`` also compares
  them with the served keys and leaves out those it links to a key. It can verify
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
record, ready to paste into the parent zone's YAML file. Zones are grouped by
parent zone, and each group is a YAML document that starts with ``---`` and a
comment naming the parent zone. Paste each group into that parent zone's YAML
file. Here's the output for two zones with different parents:

.. code-block:: yaml

   ---
   # Records for the parent zone example.com.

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
a top-level domain, and the group's comment ends ``not in this config``. An
internationalized name is written in its UTF-8 form, as ``YamlProvider``
writes record names.

Groups are in parent zone name order, and within a group the records are in
the order the YAML zone files use, so each group loads as a zone file on its
own. A group always starts with ``---``, even when the output has only one.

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
saying why: no signing targets, a target whose details couldn't be had, with
the error, a target with no keys yet, or the reason for each DS:

.. code-block:: yaml

   # DS records for nosigner.example.com.
   # Nothing to publish.
   # No signing targets.

   # DS records for pending.example.com.
   # Nothing to publish.
   # not included: 55648 13 2 6f3a1b9f543d62f724f068084f4fe6cc8f4398a3bc39201ca63c11b693883667 don't publish, the target isn't signing

With several signing targets, the record holds the DS records of all of them,
the comments name each target and its keys, and each DS that isn't included
names its target.

With ``--check-parent``, comments add what the parent lookup found: which of
the record's DS records are ``published at parent`` or ``not published at
parent``, the parent's DS records for a reported key that aren't in the record,
under ``--verify`` with those it matches to one through the served DNSKEY,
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
   # Parent DS records that can't be checked against these keys from the provider's
   # data alone:
   #   55648 13 3 efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef
   dnssec:
     type: DS
     value:
       algorithm: 13
       digest: f619e7c118ec7241ec4090fa707c359cd14df10ef187ea97f674c166bd1832f7
       digest_type: 2
       key_tag: 55648

If the lookup failed, a ``Parent DS lookup failed`` comment gives the error.

Checking a zone with --verify
.............................

``--verify`` checks what the rest of the internet sees: it asks the parent
for the zone's delegation and DS records, then asks each of the zone's
nameservers for the zone's keys and signatures, and compares all of it with
the keys the provider reports. Each zone's report then starts with a verdict
and a ``Checks`` section. The rest of the report is the same as without it.

Here's the start of the report for a zone whose chain of trust checks out:

.. code-block:: text

   Zone signed.tests.
     Verdict: Secure: the zone is signed and the chain of trust (the DS record at
         the parent vouches for one of the zone's keys, and that key signs the
         zone's other keys) from the parent to its keys checks out on every
         nameserver that answered, so validating resolvers (DNS resolvers that
         check DNSSEC, used by a large share of internet users) should accept its
         answers.
     Checks: 14 passed
       Passed:
         The parent has 1 DS record (the record in the parent zone that tells
           validating resolvers which of the zone's keys to trust) for the zone,
           found with the system's resolver, which may answer from its cache
         The parent's delegation (the NS records at the parent that say which
           nameservers serve the zone) matches the zone's own NS records, 2
           nameservers
         Every nameserver address answered for the zone, 2 in all
         Every nameserver address serves the zone signed, with DNSKEY records (the
           zone's public keys, served by its own nameservers) and signatures (RRSIG
           records, which let resolvers check that an answer came from the key
           holder unchanged), 2 in all
         Every DS record at the parent matches a key the nameservers serve, so the
           chain of trust holds
         The DNSKEY records are validly signed by the key the parent's DS record
           points at
         The SOA record is validly signed by one of the zone's keys
         All of the zone's signatures are in their validity period, the first
           expires 2026-01-31 00:00 UTC
         All nameservers serve the same DNSKEY records, key tags 56390, 64661
         The served DNSKEY records match the keys the provider reports
         Every DS record at the parent matches a key the provider reports
         The parent's DS records point at keys the provider has in use
         Every DS record at the parent uses a suitable digest type, SHA-256 or
           SHA-384
         dnssec.enabled (true) is consistent with what the nameservers serve

For a zone that's signed but has no DS record at the parent yet:

.. code-block:: text

   Zone signed.tests.
     Verdict: Signed, but not validated yet: there's no DS record (the record in
         the parent zone that tells validating resolvers which of the zone's keys
         to trust) at the parent, so resolvers treat the zone as insecure
         (resolvers accept its answers without checking signatures). Next step:
         publish the DS record at the parent.
     Checks: 1 info, 10 passed
       Info: The zone is signed but has no DS record at the parent yet
         Until the parent publishes a DS record for one of the zone's keys,
         resolvers treat the zone as insecure. Next step: once there are no
         problems or warnings here, publish the DS records that octodns-dnssec
         --output-format records shows, at the parent, usually through your
         registrar, then run --verify again.
       Passed:
         The parent's delegation (the NS records at the parent that say which
           nameservers serve the zone) matches the zone's own NS records, 2
           nameservers
         Every nameserver address answered for the zone, 2 in all
         Every nameserver address serves the zone signed, with DNSKEY records (the
           zone's public keys, served by its own nameservers) and signatures (RRSIG
           records, which let resolvers check that an answer came from the key
           holder unchanged), 2 in all
         The DNSKEY records are validly signed by one of the zone's keys
         The SOA record is validly signed by one of the zone's keys
         All of the zone's signatures are in their validity period, the first
           expires 2026-01-31 00:00 UTC
         All nameservers serve the same DNSKEY records, key tags 56390, 64661
         The served DNSKEY records match the keys the provider reports
         The DS record to publish points at a key that signs the zone's keys on
           every nameserver, key tag 64661
         dnssec.enabled (true) is consistent with what the nameservers serve

And for a zone where one of its two nameservers serves it unsigned while the
parent has a DS record:

.. code-block:: text

   Zone signed.tests.
     Verdict: Broken: Some nameservers serve the zone unsigned while the parent has
         a DS record (the record in the parent zone that tells validating resolvers
         which of the zone's keys to trust).
     Checks: 1 problem, 12 passed
       Problem: Some nameservers serve the zone unsigned while the parent has a DS
           record
         ns2.signed.tests. (10.3.0.2) serves no DNSKEY records. Resolvers that
         reach them get answers without signatures and treat the zone as bogus
         (validating resolvers refuse its answers, so it stops resolving for their
         users), so it fails for some users some of the time. This happens when
         more than one provider serves the zone but only one signs it. Take the
         unsigned provider's nameservers out of the zone's delegation (the NS
         records at the parent that say which nameservers serve the zone), at the
         parent and in the zone's NS records, or remove the DS until they're gone.
       Passed:
         The parent has 1 DS record for the zone, found with the system's resolver,
           which may answer from its cache
         The parent's delegation matches the zone's own NS records, 2 nameservers
         Every nameserver address answered for the zone, 2 in all
         Every DS record at the parent matches a key the nameservers serve, so the
           chain of trust (the DS record at the parent vouches for one of the
           zone's keys, and that key signs the zone's other keys) holds
         The DNSKEY records (the zone's public keys, served by its own nameservers)
           are validly signed by the key the parent's DS record points at
         The SOA record is validly signed by one of the zone's keys
         All of the zone's signatures (RRSIG records, which let resolvers check
           that an answer came from the key holder unchanged) are in their validity
           period, the first expires 2026-01-31 00:00 UTC
         The served DNSKEY records match the keys the provider reports
         Every DS record at the parent matches a key the provider reports
         The parent's DS records point at keys the provider has in use
         Every DS record at the parent uses a suitable digest type, SHA-256 or
           SHA-384
         dnssec.enabled (true) is consistent with what the nameservers serve

And for a zone that has a DS record at the parent but no NS records there:

.. code-block:: text

   Zone signed.tests.
     Verdict: Not delegated: the parent zone has no NS records for the zone, so
         resolvers don't use it. The DS record (the record in the parent zone that
         tells validating resolvers which of the zone's keys to trust) at the
         parent has no effect until it's delegated. Next step: add the NS records
         at the parent.
     Checks: 1 warning, 3 skipped, 4 passed
       Warning: The parent has a DS record for the zone but doesn't delegate it
         The nameservers for tests. answer for signed.tests. themselves and have no
         NS records for it, so resolvers never reach the zone's nameservers and
         answer from tests. instead. A DS record only means something alongside a
         delegation (the NS records at the parent that say which nameservers serve
         the zone), so this one has no effect yet. Next step: add NS records for
         signed.tests. to tests., pointing at the signing provider's nameservers.
         If tests. is managed with octoDNS, they go in its zone config as an NS
         record named signed, next to the DS record. If the zone isn't meant to be
         delegated, remove the DS record instead.
       Skipped: The zone's nameservers weren't checked
         The zone isn't delegated, so there are no nameservers to check from the
         parent's side. Run --verify again once it is.
       Skipped: Whether the nameservers serve the zone signed wasn't checked
         The zone isn't delegated, so there are no nameservers to check from the
         parent's side. Run --verify again once it is.
       Skipped: The parent's DS records weren't checked against the keys the
           nameservers serve
         The zone isn't delegated, so there are no nameservers to check from the
         parent's side. Run --verify again once it is.
       Passed:
         The parent has 1 DS record for the zone, found with the system's resolver,
           which may answer from its cache
         Every DS record at the parent matches a key the provider reports
         The parent's DS records point at keys the provider has in use
         Every DS record at the parent uses a suitable digest type, SHA-256 or
           SHA-384

The verdict comes first. Then come the checks that found something, most
severe first, each with a status, a summary and what it means and what to do,
then the summaries of the checks that passed, so you can see what was
covered. The first time a term such as DS record or delegation appears in a
zone's checks it's explained in brackets.

Verdicts
  ``Secure``
    The zone is signed and the chain of trust from the parent to its keys
    checks out on every nameserver that answered, so validating resolvers
    should accept its answers. There may still be warnings. See What
    ``--verify`` doesn't check below.

  ``Insecure under current guidance``
    The chain of trust checks out, but the zone's only usable signatures use
    a SHA-1 signing algorithm, see ``signature-algorithm``. RFC 9905 has
    operators of validating resolvers treat those as unsupported, so
    up-to-date validators treat the zone as insecure even though some
    deployed resolvers still validate it. Move the zone to algorithm 13, or
    8, at the provider. Its JSON status is ``insecure``.

  ``Signed, but not validated yet``
    The nameservers serve the zone signed but there's no DS record at the
    parent, so resolvers treat it as insecure. The next step is publishing
    the DS, see `Enabling DNSSEC on a zone`_. It only says so when nothing
    stands in the way: no check is a ``problem`` or ``warning``, the
    nameservers all answered, the signatures were checked, and, from
    octoDNS's config, the provider's signing state is known and it reports
    signing. A skipped
    comparison with the provider's keys doesn't stand in the way. While the
    provider reports a DNSSEC change in progress, it says to run
    ``--verify`` again once it's done instead, don't publish the DS before
    then. When the provider's state holds the DS back, for example a DS
    withdrawal was requested, it says not to publish and why, as
    ``--output-format records`` does.

  ``Signed, but not ready for a DS record yet``
    The zone is served signed with no DS at the parent, but something listed
    in the checks means publishing a DS now could break it, the verdict
    names the first. Fix that and run ``--verify`` again, don't publish the
    DS yet. ``--output-format records`` holds the DS records back then.
    Its JSON status is ``pending``.

  ``Not signed and no DS record at the parent``
    The zone is insecure, as every unsigned zone is. That's fine if you don't
    want DNSSEC. With ``dnssec.enabled: true`` it reads ``Not signed yet``
    and points at the ``config`` check, or at ``nameservers-signed`` when the
    provider reports it's signing but no nameserver serves signatures yet,
    and while the provider is applying a change it says to run ``--verify``
    again once it's done.

  ``Signed but no DS record at the parent``
    With ``dnssec.enabled: false``: the zone is insecure and on its way to
    unsigned, see `Disabling DNSSEC`_. The next octodns-sync stops signing
    once its safety checks pass, or the provider is already stopping it.
    Don't publish a DS record. Its JSON status is ``insecure``.

  ``Broken``
    At least one check found a problem, the verdict names the first. With a
    DS at the parent a problem usually means the zone is bogus, at least for
    some resolvers, so fix it straight away. A problem needs evidence from
    the zone's nameservers or the parent: when no nameserver answered with
    the zone's keys, a mismatch with the provider's key list or key states
    is a warning and the verdict is ``Couldn't be verified``.

  ``Not delegated``
    The parent zone has no NS records for the zone, or says it doesn't
    exist, so resolvers never reach the zone's nameservers and don't use it.
    A DS at the parent has no effect until the zone is delegated. Add the
    zone's NS records to the parent zone, pointing at the signing provider's
    nameservers, then run ``--verify`` again. The nameserver checks are
    skipped until then. Checks that don't need the delegation, such as the
    parent's DS records against the provider's keys, still run; with no
    nameserver asked for the zone's keys what they find is a warning.

  ``Couldn't be verified`` or ``Not fully verified``
    Something that decides the verdict couldn't be checked, for example the
    parent DS lookup failed, no nameserver answered, or signatures couldn't
    be checked. The verdict names it. octoDNS never calls a zone secure when
    it couldn't check it, nor broken on the provider's data alone.

Statuses
  ``problem``
    Something that breaks the zone for validating resolvers, or will as soon
    as something expected happens. ``octodns-dnssec`` exits with ``1``.

  ``warning``
    Something to fix or keep an eye on that doesn't break the zone now.

  ``info``
    A fact or a next step, for example that the zone is signed but has no DS
    yet.

  ``skipped``
    The check couldn't run, the detail says why and what to try.

  ``ok``
    The check passed.

The checks, by their ``id`` in the JSON output:

``parent-ds``
  The parent DS lookup, see `manager.dnssec.ds_lookup`_. ``ok`` with the
  number of DS records found, or none for an unsigned zone, or none for a
  signed zone with ``dnssec.enabled: false``, signing is being turned off.
  ``info`` when the zone is signed but there's no DS yet: publish it next,
  ``--output-format records`` shows it, or, when the provider is signing but
  reports no keys, its console does, and the check names the key tags whose
  DS ``proposed-ds`` verified, with the DS computed from the served key,
  never one for RSASHA1 or RSASHA1-NSEC3-SHA1. While the provider reports a DNSSEC
  change in progress it says to run ``--verify`` again once it's done
  instead, and when the provider's state holds the DS back, such as a
  requested DS withdrawal, it says not to publish it and why. ``skipped``
  when the lookup failed, and then nothing that depends on the parent's DS
  records is checked.

``proposed-ds``
  Only made for a signed zone with no DS at the parent, or with DS records
  at the parent when the provider reports one that isn't among them, which
  would replace them or be added. Before saying to publish a DS record it
  checks each one it would: the DS records the provider reports for keys
  nothing holds back or, with no DS at the parent and when it shows no keys,
  SHA-256 DS records computed from the served key signing keys that can
  take part in validation, see :ref:`How validation is simulated <how-validation-is-simulated>`, leaving out
  those using RSASHA1 (5) or RSASHA1-NSEC3-SHA1 (7), which RFC 9905 says
  mustn't get a DS. A DS passes when the zone would be secure with it as
  the parent's only DS on every nameserver that answered, for every
  validator policy, see :ref:`How validation is simulated
  <how-validation-is-simulated>`: a nameserver serving the zone unsigned
  fails every DS. A DS also needs the SOA record signed with its key's
  algorithm on every nameserver, whatever the parent has, see RFC 6781
  section 4.1.4: a validator that supports only that algorithm would
  otherwise find the zone's keys but no signature over its records it can
  use. A zone signed with one algorithm throughout always passes this; in
  an algorithm rollover, or with two key signing keys of different
  algorithms, only the DS for an algorithm that signs the SOA is offered.
  When that's all that
  holds DS records back the summary says the zone's records aren't signed
  with the algorithm yet, and to wait until they are, and when some are held
  back for other reasons it reads ``Some DS records can't be published
  yet``. A signature of that algorithm that couldn't be checked counts as
  one that couldn't be checked, not as a missing one. ``ok`` when they pass, ``info`` when some don't, those are
  left out of ``--output-format records``, and ``warning`` when none does,
  or there's no DS record to publish: publishing one would make the zone
  bogus. When any of the provider's DS records, one at the parent already
  included, would only pass with signatures this dnspython can't check,
  it's a ``warning`` that they couldn't all be checked, and nothing is
  verified, see ``ds_checked`` below. With DS records at the parent it says to keep them
  as they are. When different nameservers serve different key signing keys
  it says the zone looks like it has more than one signer, every signer's
  DS would have to be published together, and octoDNS doesn't support that
  yet. Not made while the provider reports a DNSSEC change in progress,
  ``dnssec.enabled`` is ``false``, the zone isn't delegated, the parent
  lookup failed or cryptography isn't installed, then nothing is checked,
  see ``ds_checked`` below.

``delegation``
  The nameservers the parent delegates to against the zone's own NS records,
  as each nameserver serves them, ignoring case as DNS does, names are shown
  lower cased. ``warning`` when they differ, listing the
  names only at the parent and only in the zone, or when the nameservers
  disagree. Resolvers may use either list, so a stale entry, for example an
  old provider's nameserver, can send them to servers that don't serve the
  signed zone. Bring both lists in line, the parent's through your registrar
  and the zone's in your config. ``info`` when the parent's nameservers serve
  the zone too, so the parent's side can't be seen on its own. When the
  parent's nameservers answer that the zone isn't delegated, it has no NS
  records there or doesn't exist, it's a ``warning`` if the parent has a DS
  for the zone, the DS has no effect without the delegation, and ``info``
  otherwise. Either way the next step is adding the NS records to the parent
  zone, and the verdict is ``Not delegated``. ``skipped`` when the delegation
  can't be found, for example the parent's nameservers can't be reached, or
  when no nameserver answered.

``nameservers-answer``
  Each address of each nameserver, in the delegation or the zone's NS
  records, is asked for the zone's SOA, DNSKEY and NS records. ``warning``
  when some time out, answer without authority (lame), or have no address.
  ``info`` when some addresses can't be reached from this host at all, often
  IPv6, but every nameserver answered at another address. ``skipped`` when
  none answered: they're down, or this host can't ask them directly. Also
  ``skipped`` when the zone isn't delegated, as are ``nameservers-signed``
  and, with a DS at the parent, ``chain``.

``nameservers-signed``
  Whether each nameserver serves the zone signed: DNSKEY records with their
  signatures and a signed SOA record. With a DS at the parent validators can
  use, any nameserver serving it unsigned is a ``problem``, resolvers that
  reach it treat the zone as bogus. When the zone isn't signed and the
  parent only has DS records validators can't use, they disregard them and
  the zone is insecure, not bogus: a ``warning`` giving the same advice on
  them as ``parent-ds-keys`` and ``parent-ds-digest``, see :ref:`Advice on
  DS records <advice-on-ds-records>`, the verdict is ``Insecure``. With
  some nameservers unsigned and only such DS records at the parent, the
  messages say there's no DS validators can use. This is the hazard when more than one provider serves a
  zone but only one signs it, see `dnssec.targets`_. Without a DS, some
  unsigned nameservers are a ``warning``, publishing a DS would break them,
  and a provider that says it's signing while none of the nameservers serve
  signatures yet is a ``warning`` too. Both are ``info`` instead while the
  provider reports a DNSSEC change in progress, or ``dnssec.enabled`` is
  ``false`` and signing is being turned off. ``info`` when the zone isn't
  signed.

``chain``
  How validators see the zone with the parent's DS records, on each signed
  nameserver, see :ref:`How validation is simulated <how-validation-is-simulated>`. A DS leads to the zone's
  keys there when it matches a served key that can take part in validation
  and that key signs the DNSKEY records with a valid signature in its
  validity period; a matching key that doesn't sign them isn't enough. The
  SOA record is the signature checks' to report.
  ``problem`` when, for validators that use any digest type, no DS does on
  some or all nameservers, the zone is bogus there. ``warning`` when no DS
  at the parent is for a key algorithm validators support: they disregard
  such DS records and treat the zone as insecure (RFC 6840 section 5.2), so
  the verdict is ``Insecure``. ``warning`` when the zone fails only for
  validators that use the strongest digest type present, with the verdict
  reading ``Secure for validators that use any of the parent's DS digest
  types``. ``warning`` when some DS records lead to no key that signs on any
  nameserver, usually left over from an old key, or for a key the provider
  reports as ``published``, pre-published for a rollover, which is left
  alone, said to be one that may be when only the key tag and algorithm
  match, or when the matching key
  doesn't have the SEP flag, which resolvers accept but usually means the
  DS is for the ZSK. Only DS records of a digest type octoDNS can check,
  SHA-1, SHA-256 or SHA-384, are used, others are mentioned, as are DS
  records for algorithms validators don't support and SHA-1 ones ignored
  next to stronger ones (RFC 4509), so a right SHA-1 DS doesn't make up for
  a wrong SHA-256 one. ``skipped`` when none of them can be checked, the
  verdict is then ``Couldn't be verified``. Its detail says what each DS
  leads to on which nameservers, and the advice follows
  :ref:`Advice on DS records <advice-on-ds-records>`: with some nameservers failing it never says to
  remove the DS records the others need, and when no DS works anywhere it
  ends with removing the DS as the way out if the zone has to resolve
  before a fix is in place. When some nameservers fail while they serve or
  sign with different keys it says that's normal for a short while after a
  key change, to contact the provider if it lasts, and gives the same way
  out. Without cryptography a signature in its
  validity period stands for a valid one, the verdict is then ``Not fully
  verified``.

``dnskey-signature`` and ``soa-signature``
  The signatures over the DNSKEY records, which must be made by exactly the
  key the parent's DS points at, not another with the same key tag, and
  over the SOA record, which must be made by one of the served keys,
  checked cryptographically on each nameserver. With a DS validators can
  use a bad signature is a ``problem``, otherwise a ``warning``. One valid
  signature is enough. ``skipped`` when cryptography isn't installed, see
  below, or the signatures that count use an algorithm this dnspython can't
  check: for the DNSKEY records those by the key the DS points at, otherwise
  all of them, so another key's unsupported algorithm doesn't hide a bad
  signature.

``signature-validity``
  The validity periods of those signatures, per nameserver and record set.
  Only a signature that checks out counts, judged on its own validity
  period: one that can't be checked, e.g. for its algorithm, lends it none.
  When no signature that counts is in its validity period, it's a
  ``problem`` with a DS validators can use and a ``warning`` otherwise. ``skipped`` when no
  signature that counts could be checked anywhere. A record set none of
  whose signatures that count check out isn't judged, the signature checks
  report it, and an ``ok`` then lists those record sets. An expired signature
  served alongside a valid one in its period is a ``warning``: resolvers only
  need one, but a signer normally drops old signatures. Expiring within 3 days
  while in the last quarter of its validity period is a ``warning``, re-signing
  may have stopped. Signers that sign answers as they're asked for use
  periods of a couple of days, so this doesn't flag them.

``signature-algorithm``
  About RSASHA1 (algorithm 5) and RSASHA1-NSEC3-SHA1 (7). RFC 9905
  deprecates these SHA-1 signing algorithms: resolver software keeps
  validating them, but operators of validating resolvers are to treat them
  as unsupported. With a DS at the parent validators can use it's judged
  from how validators of both kinds see the zone, see :ref:`How validation is simulated <how-validation-is-simulated>`:

  - A ``warning`` when the parent's only DS records validators can use are
    for those algorithms: validators that treat them as unsupported treat
    the zone as insecure, and the verdict is ``Insecure under current
    guidance``. When the zone is also signed with another algorithm, in the
    middle of an algorithm rollover, it says so, and the next step is the DS
    for that algorithm's key when publishing it is shown to work, see
    :ref:`Advice on DS records <advice-on-ds-records>`.
  - A ``problem`` when the parent also has a DS for another algorithm but on
    some nameserver only the SHA-1 algorithms lead to valid signatures, for
    the DNSKEY or the SOA records: validators that treat them as unsupported
    expect valid signatures by the other algorithm, find none, and treat the
    zone as bogus, while the others validate it. The verdict is ``Broken``,
    saying so.

  Without one it's a ``warning`` when on some nameserver the DNSKEY or SOA
  records' only usable signatures use those algorithms, usable meaning
  checked valid and in its validity period now. A zone with usable
  signatures by another algorithm throughout is plain ``Secure``. Move the
  zone to algorithm 13, or 8, at the provider. RFC 9905 also says not to
  create DS records for these algorithms, so octoDNS never offers or
  advises one, of any digest type, see ``proposed-ds`` and
  ``parent-ds-digest``. Older algorithms dnspython refuses or can't check,
  such as RSAMD5 (1), DSA (3, 6) and GOST (12), leave the signature checks
  ``skipped`` and the zone ``Couldn't be verified``.

``dnskey-consistent``
  Whether every signed nameserver serves the same keys. ``warning`` when they
  differ, normal for a short while after a key change.

``dnskey-unusable``
  Only made when a nameserver serves a DNSKEY record that can't be used,
  such as one with an empty public key or a protocol other than 3.
  ``warning``: resolvers ignore it and so do the other checks, but it's a
  sign of a fault at the signer.

``dnskey-provider``
  The served keys against the keys the provider reports. ``warning`` when the
  provider reports a key, other than a ``retired`` or ``unpublished`` one, that isn't
  served, or a key is served that the provider doesn't report: a rollover in
  progress, another signer, or the provider's API lagging behind. Some
  providers' APIs only show their key signing keys, Route 53's for example.
  When the provider reports no zone signing key at all, no key without the
  SEP flag and none with the ``zsk`` role, served zone signing keys it
  doesn't report are expected: the check is ``ok`` and its summary lists
  their key tags. A served key it doesn't report that has the SEP flag, is
  revoked, or comes alongside a reported zone signing key is still a
  ``warning``. ``skipped`` without the provider's keys, and when the
  provider reports no keys at all, as some providers don't expose them.

``parent-ds-keys``
  The parent's DS records against the provider's keys. ``problem`` when none
  match, a ``warning`` instead when they're all for key algorithms
  validators don't support or of a digest type they can't use, it says
  which, they disregard them and the zone is insecure, see ``chain``, or
  when no nameserver answered with the zone's keys, see
  :ref:`Advice on DS records <advice-on-ds-records>`.
  ``warning`` when some don't, or can't be checked, a DS that can't be
  checked never counts as one that matches none, for example a DS
  of a digest type the provider only reports other DS records for. These
  compare against the provider's API, so when the served zone validates,
  ``chain`` and the signature checks pass, a mismatch is a ``warning``: the
  provider's list and what's served disagree, work out which is right
  before changing the DS records. A DS that matches no provider key is only
  said to be removable when the report's change removes it, see
  :ref:`Advice on DS records <advice-on-ds-records>`. ``skipped`` without the provider's keys, and when
  the provider reports no keys at all, as some providers don't expose them.
  Skipped comparisons with the provider's keys don't change the verdict,
  the checks against what the nameservers serve, such as ``chain`` and the
  signature checks, decide it.

``parent-ds-key-state``
  The provider's state for the keys the parent's DS records point at.
  ``warning`` for a DS for a retired or unpublished key while another points
  at a key in use, ``problem`` when they all point at such keys, a
  ``warning`` instead when the served zone validates, as for
  ``parent-ds-keys``, when validators can't use any of the parent's DS
  records, the zone is insecure either way and no breakage is predicted,
  when no nameserver answered with the zone's keys, saying the DS records
  may include one for a key in use when one could be, else still saying
  the zone becomes bogus once the provider stops publishing the key, or
  when another DS can't be checked against the provider's keys and may
  point at one in use: one with the tag and algorithm of a key in use. One
  whose tag or algorithm rules out every key in use doesn't. Only made when a DS matches
  one of the provider's keys. When the zone validates and no change is given it says why, see
  :ref:`Advice on DS records <advice-on-ds-records>`, or that the key the
  provider has in use doesn't sign the zone's keys yet.

``parent-ds-digest``
  ``warning`` for a DS at the parent with a SHA-1 or other unsuitable digest
  type. It gives the report's change when it removes it, which replaces it
  with a SHA-256 DS for the same key when that's shown to keep the zone
  validating and the provider's state allows it. For a key using RSASHA1 or
  RSASHA1-NSEC3-SHA1 it says to move the zone to another algorithm first
  instead, RFC 9905 says not to create DS records for those.

``config``
  ``dnssec.enabled`` against what's served. ``problem`` when it's ``false`` or
  not set, the zone isn't signed and the parent has a DS validators can
  use. ``warning`` when
  it's ``false`` and the parent still has a DS, remove the DS first. ``info``
  when it's ``true`` but the zone isn't signed yet, sync next, or, while the
  provider reports a DNSSEC change in progress, run ``--verify`` again once
  it's done. ``info`` when it's ``true`` and the provider reports it's
  signing but no nameserver serves the zone signed, see
  ``nameservers-signed``. ``info`` when it's ``false`` and the zone is still
  signed with no DS at the parent, the expected step on the way to unsigned.

While a provider reports a DNSSEC change in progress, ``in_progress`` in its
state, the checks don't advise syncing or publishing a DS record, and
mismatches the change explains are ``info``. Problems with a DS at the
parent, such as a broken chain or bad signatures, stay problems, but
instead of saying to publish, replace or remove DS records they say to wait
for the provider to finish and run ``--verify`` again before changing them.

The same goes when the provider's state holds DS records back, the reasons
``--output-format records`` gives, such as a DS withdrawal requested: no
check or verdict says to publish, replace or remove a DS, they say why to
leave the DS records alone instead. Two exceptions:

- Removing a DS is still advised when the provider's state calls for it, a
  DS withdrawal was requested or the provider isn't signing, unless a change
  is in progress.
- When the zone is bogus because a DS is at the parent but the nameservers,
  or some of them, serve it unsigned, or no DS leads to a key that signs on
  any nameserver, they say to wait and then that removing the DS is the way
  out if the zone has to resolve before then. When the reason is a DS
  withdrawal requested or the provider not signing, they say removing the
  DS is what resolves it, only publishing one waits.

.. _advice-on-ds-records:

Advice on DS records
  A specific change to the parent's DS records, naming the DS records to
  publish or remove, is only given for one of three shapes. Otherwise the
  report says what each DS leads to on each nameserver and not to change
  the DS records yet, with why.

  - Publishing the first DS, when there's none at the parent: the enable
    flow, see ``parent-ds`` and ``proposed-ds``.
  - Removing DS records: those that lead to no key that signs the DNSKEY
    records, match none of the provider's keys, are for keys it's retiring
    or doesn't publish, or have an unsuitable digest type. All of them, or
    else only those that lead nowhere, when the DS records left leave the
    zone no worse on every nameserver for every validator policy. A DS that
    points at a key the provider still has in use is only removed when
    another DS for that key stays. A DS for a key the provider reports as
    ``published`` is in use that way, pre-published for a rollover. A DS is
    linked to one of the provider's keys directly or through the served key
    it matches, so their digest types can differ; one that can't be linked
    either way but has the tag and algorithm of a key the provider only
    reports by other digest types may be in use and isn't removed.
  - A single-key rollover or repair: publishing one new DS, for a key with
    the SEP flag whose signature over the DNSKEY records checked out on
    every nameserver, not of a SHA-1 algorithm, that the provider has in
    use, its state not ``retired``, ``unpublished`` or ``published``, and
    doesn't report as a zone signing key, or any such key when it reports
    no keys, then removing the old DS records named, or none, once the new
    one is there. A key the provider only reports by DS records matches the
    served key by any of them of a digest type that can be checked. The
    zone's records have to be signed with the new DS's key algorithm on
    every nameserver first, whatever the parent has, see ``proposed-ds``.
    The new DS has to validate the zone on its own, see
    ``proposed-ds``, and both the RRset with it added and the one after the
    removals have to leave the zone no worse on every nameserver for every
    policy. The steps are given in that order.

  Without the provider's keys any removal, alone or after publishing a DS,
  ends with "unless a key rollover that needs it is under way".

  No worse means, for each validator policy and nameserver, secure where it
  was secure, otherwise as it was, secure, or insecure for validators that
  treat the SHA-1 algorithms as unsupported, see :ref:`How validation is
  simulated <how-validation-is-simulated>`. Either way no validator may
  see the zone as bogus afterwards, on any nameserver, so a zone that's
  bogus for another reason, such as an expired SOA signature, gets no DS
  change until that's fixed. Of the changes that qualify,
  the one that leaves the zone secure everywhere, then in the most places,
  then removes the most, then adds nothing is given, and every check that
  advises a change gives that one. When it leaves DS records the checks
  would see gone, a check about one of those says removing it isn't shown
  to work yet, and the change ends with making it, then running
  ``--verify`` again.

  No change is given unless every nameserver that answered serves the zone
  signed, they all serve and sign the DNSKEY records with the same keys,
  and every signature that counts was checked.

  No change is given while a delegated nameserver wasn't checked and the
  parent has a DS: a nameserver none of whose addresses answered enough to
  tell how it serves the zone, unreachable, lame or timing out, or whose
  addresses couldn't be found, may rely on DS records the others don't.
  Removing one could break it, and so could adding one: validators ignore
  a SHA-1 DS next to a stronger one (RFC 4509), and those that only use the
  strongest digest type present ignore the weaker ones. The checks say
  which nameserver wasn't checked, to keep the DS records as they are and
  to run ``--verify`` again once every nameserver answers; the way out,
  removing every DS, is still said where the zone is bogus on a nameserver
  that answered. ``proposed-ds`` holds back every DS not at the parent
  yet with that reason, and ``--output-format records`` keeps the parent's
  DS records as they are. Without a DS at the parent, the enable flow, the
  verdict says not to publish one yet.

  When some nameserver serves the zone unsigned and validators can't use
  any of the parent's DS records, removing them all is the change, given
  by ``nameservers-signed``, ``parent-ds-keys`` and ``parent-ds-digest``
  alike: validators see the zone the same with or without them.

  When no change is given the checks say why: a nameserver wasn't checked,
  cryptography isn't
  installed, some nameservers serve the zone unsigned, none answered
  enough, the nameservers disagree, a key change may still be reaching
  them, the fix needs more than one new DS at once, a signature couldn't be
  checked, the SOA record has no valid
  signature, the DNSKEY records have no valid signature, only a zone
  signing key signs them, the zone's keys only use a SHA-1 algorithm, the
  zone's records aren't signed with a new key's algorithm yet, or, when
  the dnskey-provider or parent-ds-keys check finds them apart, the
  provider's key list and what's served don't line up.

  A ``problem``, and so a ``Broken`` verdict and exit status 1, needs
  evidence from the zone's nameservers or the parent that validators fail
  the zone. The provider's key list or key states alone, with no DNSKEY
  answer from any nameserver, aren't: ``parent-ds-keys`` and
  ``parent-ds-key-state`` are then warnings, and the verdict is
  ``Couldn't be verified``.
  The verdict only says to change the DS records when a check gives a
  change that can be made now. The exceptions are the ways out above,
  removing the DS when ``dnssec.enabled`` is ``false``, and removing it
  when the zone isn't delegated.

.. _how-validation-is-simulated:

How validation is simulated
  The checks share one model of validation, one definition of whether a
  nameserver validates. A served DNSKEY can take part when it's a zone key,
  isn't revoked, has protocol 3 and an algorithm validators support. A DS
  is used when its digest type can be checked and its key algorithm is
  supported, with SHA-1 DS records ignored next to stronger ones (RFC 4509).
  Four validator policies are modelled: using any digest type present or
  only the strongest, each either still accepting RSASHA1 and
  RSASHA1-NSEC3-SHA1 or treating them as unsupported. For a DS RRset and a
  policy, a nameserver that answered is:

  - insecure when the policy uses none of the DS records,
  - secure when a DS the policy uses matches a key that can take part, that
    key's signature over the DNSKEY records checked out and is in its
    validity period, and so does a signature over the SOA record by a key
    of an algorithm the policy accepts,
  - unverified when it would be secure but some of those signatures
    couldn't be checked, without cryptography or for their algorithm, the
    verdict is then ``Not fully verified``,
  - bogus otherwise, including when it serves the zone unsigned.

  ``chain``, ``signature-algorithm``, ``proposed-ds``, the verdict and every
  piece of advice on DS records use it, with the parent's DS records or the
  set a change would leave. Only secure counts towards a DS to publish or a
  change to make.

What ``--verify`` doesn't check
  ``--verify`` checks the delegation, each nameserver that answers, the
  zone's keys, and the signatures over its DNSKEY and SOA records. It
  doesn't check how the zone proves a name doesn't exist (NSEC or NSEC3
  records), the signatures on its other records, whether the parent zone is
  signed itself or the signature on the parent's DS records, or nameservers
  it couldn't reach from where it ran. A ``Secure`` verdict means what it
  checked is right, which covers the usual mistakes.

How the checks are made
  The delegation and the nameservers' addresses are found as
  `manager.dnssec.ds_lookup`_ sets. With ``authoritative`` octoDNS follows
  referrals from the root servers and never uses the system's resolver. With
  ``resolver`` the system's resolver finds the parent zone's nameservers and
  the zone's nameservers' addresses, and the parent's nameservers are then
  asked for the delegation directly. Either way each of the zone's
  nameservers is asked directly, without recursion and with DNSSEC records
  requested, over UDP and over TCP when an answer is truncated, since a
  recursive resolver can't show differences between nameservers.

  Every address a nameserver has is asked, those in the parent's glue and
  those its own A and AAAA records give, since resolvers may use either.
  When a nameserver answers some queries and then stops, what it answered
  still counts: an SOA record without a signature shows it serves the zone
  unsigned even when its DNSKEY or NS query then times out.

  Names and error messages from DNS answers are shown in DNS presentation
  format: a byte that isn't printable, such as a newline, shows as
  ``\DDD``, its decimal value, and so does a ``[`` followed by another.

Network requirements
  ``--verify`` needs outbound access to port 53, over UDP and TCP, to the
  zone's nameservers and, with ``ds_lookup: authoritative``, to servers
  across the internet. When nameservers can't be reached the checks that need
  them are ``skipped`` with a message saying so. Run ``--verify`` from a
  host that can reach nameservers directly, many corporate networks only
  allow DNS through their own resolvers. Addresses this host can't reach at
  all, such as IPv6 ones without IPv6, aren't counted as failures.

Checking signatures
  The signature checks need the optional ``cryptography`` package, which
  dnspython uses. Install it with::

    pip install 'dnspython[dnssec]'

  Without it the two signature checks are ``skipped``, everything else is
  still checked, and the verdict for a zone with a DS is ``Not fully
  verified`` rather than ``Secure``.

With ``--output-format json`` each zone has ``checks``, a list of objects with
``id``, ``status``, ``summary`` and ``detail``, which is ``null`` for most
checks that passed, and ``verdict``, an object with ``status``, one of
``secure``, ``pending``, ``insecure``, ``broken``, ``unverified`` or
``undelegated``, ``summary``, and ``publish_ds``: ``true`` when the verdict
says to publish a DS record now, ``false`` when there's none at the parent
and it says not to, ``null`` when there's one already, and
``publishable_ds``, a list of the DS records ``proposed-ds`` verified,
the provider's or, when it shows no keys, those computed from the served
keys, whether or not there's a DS at the parent, and ``ds_checked``,
whether they could be checked, ``held_ds``, an object of the DS records
``proposed-ds`` checked and held back, RDATA text, to why, empty when they
couldn't be checked, and ``linked_ds``, an object of the parent's DS
records, RDATA text, that match one of the provider's keys directly or
through the served key they match, each to the DS records of the
provider's keys it matches. When they couldn't be checked, for example
cryptography isn't installed, a signature one of them leads to uses an
algorithm this dnspython can't check, ``dnssec.enabled`` is ``false``, a DNSSEC
operation is in progress or the parent lookup failed, ``publishable_ds``
lists the provider's DS records already at the parent, publishing those
changes nothing. ``planned_ds`` is the parent's DS RRset, RDATA text,
after the next step of the change the checks give, see :ref:`Advice on DS
records <advice-on-ds-records>`: the parent's DS records plus the DS it
publishes, or, for a change that only removes, less those it removes.
``null`` when there's no change to make now, or no DS at the parent.
``planned_removals`` lists the DS records to remove once the new one is
visible, after which ``--verify`` is to be run again. When the provider's
keys aren't known, a DS that looks unused may be placed ahead of a key
rollover, so the change's removals, now or after its next step, are
conditional: ``conditional_removals`` lists them, ``planned_ds`` keeps
them and ``planned_removals`` doesn't list them. For the same reason no
DS is added that would make validators of some policy ignore one at the
parent, for example a SHA-256 DS next to SHA-1 ones. When a signing target's
keys or state couldn't be read, the checks give no change to make and
nothing new to publish: ``planned_ds`` is ``null``, ``publishable_ds``
lists only DS records already at the parent, ``publish_ds`` isn't
``true``, and the checks say the provider's keys/state couldn't be read.

``--output-format records`` writes a complete DS RRset, so under
``--verify`` it never leaves out a DS that's at the parent unless the
change removes it. Without a DS at the parent, the enable flow, the record
holds the provider's DS records in ``publishable_ds``, only when
``publish_ds`` is ``true``. With DS records at the parent the record is
``planned_ds``, or, with no change to make, exactly the parent's DS
records. A publish then remove change gives the intermediate set, both
the old and new DS records, with a comment naming those to remove once the
new one is visible; a DS removed by a change that only removes is left out
with a comment; a conditional removal is kept with ``kept: remove it only
if no key rollover that needs it is under way``, after ``once the new DS is
visible at the parent`` when the change publishes one first; any other
parent DS, the provider's or not, is kept with ``kept, the parent has
it``. The provider's other DS records are held back
with ``--verify found it`` and the reason from ``held_ds``, else ``--verify
found it can't be published yet, see the checks above``, ``--verify
couldn't check it`` or ``--verify gives no change that adds it now``.
Under ``--verify`` the parent DS records that can't be checked against
the provider's keys leave out those in ``linked_ds``, and each shows as at
the parent only under the provider's key it matches; without it their
heading says the check is against the provider's data alone. The verdict is ``null`` without ``--verify``. With ``--output-format
records`` the verdict and the summaries of any problems and warnings are
comments at the top of the zone's block:

.. code-block:: yaml

   # DS records for signed.tests.
   # Verdict: Broken: Some nameservers serve the zone unsigned while the parent has
   # a DS record (the record in the parent zone that tells validating resolvers
   # which of the zone's keys to trust).
   # Problem: Some nameservers serve the zone unsigned while the parent has a DS
   # record
   # No new DS record to publish.
   # Under --verify this record is the parent's complete DS RRset as it is,
   # --verify gives no change to make now.
   # kept, the parent has it: 64661 13 2 947d734398f4251b604c90912869b976a74b470846344e5822bec0823cad09a4
   # Parent DS lookup found 1 DS record(s), one resolver's view, it may be cached
   signed:
     type: DS
     value:
       algorithm: 13
       digest: 947d734398f4251b604c90912869b976a74b470846344e5822bec0823cad09a4
       digest_type: 2
       key_tag: 64661

Exit status
...........

``octodns-dnssec`` exits with ``0`` when it prints the report. With
``--check-parent`` or ``--verify``, it prints the report and then exits with
``1`` if any zone's parent DS lookup failed, including one with a DS it can't
parse. Under ``--verify`` a zone whose verdict is ``Not delegated`` is the
exception: a parent that says the name doesn't exist fails the DS lookup, and
the verdict already explains it. With ``--verify``, it also exits with ``1``
if any zone has a check with a ``problem``, warnings don't change the exit
status. With or without
either, it prints the report and then exits with ``1`` if getting any
target's state or keys failed. A config error stops the command with a
non-zero status. Without ``--verify``, DS records that don't match, or aren't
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

#. Check the parent and the served zone before you disable signing. The
   report shows ``Parent DS lookup found 0 DS record(s)`` once the lookup no
   longer sees them, and the verdict is ``Signed, but not validated yet``. A
   ``Secure`` verdict means the DS is still there, don't go on::

     octodns-dnssec --config-file=./config/production.yaml --verify example.com.

#. Set ``dnssec.enabled: false`` on the zone.

   ``--verify`` now reports ``Signed but no DS record at the parent`` and
   that signing is being turned off. It doesn't suggest publishing a DS
   record while ``dnssec.enabled`` is ``false``.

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

#. Once a sync has stopped signing, check again. The verdict is ``Not signed
   and no DS record at the parent``. While the provider is still applying
   the change the verdict says so, run it again once it's done. A
   ``Broken`` verdict here means a DS is still published or a nameserver
   still serves old signatures, see the checks::

     octodns-dnssec --config-file=./config/production.yaml --verify example.com.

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

#. Remove the old DS at the parent and wait at least its TTL. Then check that
   the verdict is ``Signed, but not validated yet``, see
   `Checking a zone with --verify`_::

     octodns-dnssec --config-file=./config/production.yaml --verify example.com.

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
   sync. Wait at least the old NS TTL. ``--verify``'s ``delegation`` check
   should pass, with only the new provider's nameservers.

#. Start signing at the new provider:

   .. code-block:: yaml

      dnssec:
        enabled: true
        targets:
          - new

   Sync.

#. Before you publish the new DS, make sure the old provider's nameservers
   are out of the delegation, at the parent and in the zone's apex NS
   records, and that the old NS TTL has passed. ``--verify`` should show
   ``Signed, but not validated yet`` with no problems or warnings. Then get
   the new DS and publish it at the parent, as in
   `Enabling DNSSEC on a zone`_, and run ``--verify`` again until the
   verdict is ``Secure``::

     octodns-dnssec --config-file=./config/production.yaml --verify example.com.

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
  it signs with or publishes. If your API can't show the zone signing keys,
  only the key signing keys, report the keys it has and leave the others
  out, ``octodns-dnssec --verify`` doesn't count served zone signing keys
  as a mismatch when a provider reports none. If your API exposes no keys at
  all, return an empty list: ``--verify`` then skips its comparisons with the
  provider's keys and checks what the nameservers serve, and
  ``octodns-dnssec`` points people at your console for the DS record. Each
  key is a dict with:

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
