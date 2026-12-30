#!/usr/bin/env python

"""
implementation of TNT
"""

from __future__ import annotations

import argparse
import bz2
import datetime
import json
import logging
import os
import stat
import sys
import time
from collections import deque
from collections.abc import Iterator
from enum import Enum
from pathlib import Path
from typing import Any, LiteralString

from scamper import (
    ScamperAddr,
    ScamperCtrl,
    ScamperFile,
    ScamperInst,
    ScamperPing,
    ScamperTrace,
    ScamperTraceHop,
)

tunnels: dict[tuple[ScamperAddr | None, ScamperAddr | None], Tunnel] = {}
# Explicit and implicit tunnels. Their LSRs are visible in the original trace, so
# nothing is revealed and they are kept apart from the revealed tunnels above.
visible_tunnels: dict[tuple[ScamperAddr, ScamperAddr], Tunnel] = {}
# Userids that have ever had a trace. A trace is deleted once it is complete, so
# the live traces dict alone can't tell a finished trace from a new one.
known_userids: set[int] = set()
# Userid of the trace each entry of visible_tunnels was taken from.
visible_owner: dict[tuple[ScamperAddr, ScamperAddr], int] = {}


class IngressStatus(Enum):
    NULL = 0
    START = 1


TNTHOP_INGR = 1 << 0  # Ingress node
TNTHOP_EGR = 1 << 1  # Egress node
TNTHOP_INTERN = 1 << 2  # Internal
TNTHOP_EXP = 1 << 3  # Explicit
TNTHOP_IMP_QT = 1 << 4  # Implicit qttl
TNTHOP_IMP_UT = 1 << 5  # Implicit UTURN
TNTHOP_OPA = 1 << 6  # Opaque
TNTHOP_INV = 1 << 7  # Invisible

TNTDISC_FRPLA = 1 << 0  # FRPLA trigger
TNTDISC_RTLA = 1 << 1  # RTLA trigger
TNTDISC_DUP_IP = 1 << 2  # Duplicate IP trigger
TNTDISC_MTTL = 1 << 3  # mTTL trigger
TNTDISC_DPR = 1 << 4  # discovery with DPR
TNTDISC_BRPR = 1 << 5  # discovery with BRPR
TNTDISC_BUD = 1 << 6  # discovery wth buddy IP
TNTDISC_INC = 1 << 7  # incomplete discovery
TNTDISC_REV = 1 << 8  # hop was revealed
TNTDISC_PREV = 1 << 9  # hop is bfr non-rsp ing
TNTDISC_NTH_REV = 1 << 10  # nothing revealed
TNTDISC_INGR_NF = 1 << 11  # ingress not found
TNTDISC_TGT_NR = 1 << 12  # target not reached
TNTDISC_BUD_REP = 1 << 13  # buddy report

TUNNELTYPE_EXP = 1 << 0  # Explicit tunnel
TUNNELTYPE_INV = 2 << 0  # Invisible tunnel
TUNNELTYPE_IMP = 3 << 0  # Implicit tunnel
TUNNELTYPE_OPA = 4 << 0  # Opaque tunnel


class Trigger(Enum):
    NULL = 0
    DUP_IP = 1
    RTLA = 2
    FRPLA = 3
    MTTL = 4


class RevMode(Enum):
    NULL = 0
    DPR = 1
    BRPR = 2


def ittl(ttl: int) -> int:
    if ttl > 128:
        return 255
    if ttl > 64:
        return 128
    if ttl > 32:
        return 64
    return 32


class Test:
    def __init__(
        self,
        method: str,
        dst: ScamperAddr,
        vp: str | None = None,
        userid: int | None = None,
    ):
        self.method = method
        self.dst = dst
        self.start_ttl: int | None = None
        self.userid: int | None = None
        self.vp = vp

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Test):
            return NotImplemented
        return self.method == other.method and self.dst == other.dst

    def __hash__(self) -> int:
        return hash((self.method, self.dst))

    def __str__(self) -> str:
        return f"{self.method} to {self.dst} from {self.vp}"


def process_queue(
    queue: deque[Test],
    ctrl: ScamperCtrl[dict[ScamperInst, deque[Test]]],
    instmap: dict[str, ScamperInst],
) -> None:
    while len(queue) > 0:
        test = queue.popleft()
        if test.vp not in instmap:
            continue
        inst = instmap[test.vp]

        if test.dst.is_reserved() or test.dst.is_rfc1918():
            continue
        if test.method == "trace":
            ctrl.do_trace(
                test.dst,
                firsthop=test.start_ttl,
                userid=test.userid,
                attempts=1,
                method="icmp-paris",
                inst=inst,
                sync=False,
                wait_timeout=1,
                squeries=5,
            )
        elif test.method == "ping":
            ctrl.do_ping(test.dst, sync=False, inst=inst, attempts=1, wait_timeout=1)


def process_hops_pings(
    trace: TntTrace,
    hops: Iterator[TntHop | None],
    pings: PingTests,
    queue: deque[Test] | None,
    probed: set[ScamperAddr] | None = None,
    vp: str | None = None,
) -> None:
    for hop in hops:
        if hop is None:
            continue
        src = hop.src
        if not isinstance(src, ScamperAddr):
            continue
        if src.is_reserved() or src.is_rfc1918():
            continue
        if pings.is_probed(src):
            rttl = pings.get_rttl(src)
            hop.ping_rttl = rttl
            if rttl is not None:
                hop.er_ittl = ittl(rttl)
        else:
            if trace:
                trace.waiting += 1
            pings.block(src, hop, trace)

            if queue is not None and (probed == None or src not in probed):
                if probed != None:
                    probed.add(src)
                t = Test("ping", src, vp=vp)
                queue.append(t)


class TunnelTest:
    def __init__(
        self,
        start_addr: ScamperAddr,
        next_addr: ScamperAddr,
        target_addr: ScamperAddr,
        trigger_type: Trigger,
        userid: int,
        ingress_status: IngressStatus,
    ):
        self._start_addr = start_addr
        self._next_addr = next_addr
        self._target_addr = target_addr
        self._ingress_status = ingress_status
        self._userid = userid
        self._trigger_type = trigger_type
        self._iteration = 1
        self._rev_mode = RevMode.NULL

    @property
    def dst(self) -> ScamperAddr:
        return self._target_addr

    @property
    def userid(self) -> int:
        return self._userid

    @property
    def trigger_type(self) -> Trigger:
        return self._trigger_type

    @trigger_type.setter
    def trigger_type(self, value: Trigger):
        self._trigger_type = value

    @property
    def iteration(self) -> int:
        return self._iteration

    @iteration.setter
    def iteration(self, value: int):
        self._iteration = value

    @property
    def rev_mode(self) -> RevMode:
        return self._rev_mode

    @rev_mode.setter
    def rev_mode(self, value: RevMode):
        self._rev_mode = value

    @property
    def start_addr(self) -> ScamperAddr:
        return self._start_addr

    @start_addr.setter
    def start_addr(self, value: ScamperAddr):
        self._start_addr = value

    @property
    def next_addr(self) -> ScamperAddr:
        return self._next_addr

    @next_addr.setter
    def next_addr(self, value: ScamperAddr):
        self._next_addr = value

    @property
    def target_addr(self) -> ScamperAddr:
        return self._target_addr

    @target_addr.setter
    def target_addr(self, value: ScamperAddr):
        self._target_addr = value

    @property
    def ingress_status(self) -> IngressStatus:
        return self._ingress_status

    @ingress_status.setter
    def ingress_status(self, value: IngressStatus):
        self._ingress_status = value


# Canonical ScamperAddr per address, so hops share rather than copy them.
_addr_pool: dict[ScamperAddr, ScamperAddr] = {}
# Likewise for MPLS label stacks, which repeat for every trace through a tunnel
_label_pool: dict[tuple[tuple[int, int | None], ...], tuple[tuple[int, int | None], ...]] = {}


class TntHop:
    # The ScamperTraceHop is not retained: every field the analysis needs is
    # copied out once at construction, so the underlying C objects (and the
    # trace they reference) can be freed as soon as the TntTrace is built.
    __slots__ = (
        "_disc",
        "_er_ittl",
        "_has_hop",
        "_iteration",
        "_labels",
        "_ping_rttl",
        "_probe_ttl",
        "_q_ttl",
        "_reply_ttl",
        "_rtt",
        "_src",
        "_te_ittl",
        "_ttl_exp",
        "_types",
    )

    def __init__(self, hop: ScamperTraceHop | None, trace: TntTrace, vp: str) -> None:
        self._types = 0
        self._disc = 0
        self._iteration = 0
        self._ping_rttl = None
        self._er_ittl = None
        self._has_hop = hop is not None
        if hop is None:
            self._src = None
            self._ttl_exp = None
            self._q_ttl = None
            self._probe_ttl = None
            self._reply_ttl = None
            self._te_ittl = None
            self._rtt = None
            self._labels = None
            return

        src = hop.src
        # The same routers recur across many traces: share one object each
        self._src = _addr_pool.setdefault(src, src) if src else None
        self._ttl_exp = hop.is_icmp_ttl_exp()
        self._q_ttl = hop.icmp_q_ttl
        self._probe_ttl = hop.probe_ttl
        reply_ttl = hop.reply_ttl
        self._reply_ttl = reply_ttl
        self._te_ittl = ittl(reply_ttl) if reply_ttl is not None else None
        rtt = hop.rtt
        self._rtt = rtt.total_seconds() if rtt is not None else None

        # MPLS label stack as ((label, mpls_ttl), ...), None if no MPLS ext
        labels = None
        exts = hop.icmp_exts
        if exts is not None:
            mpls = exts.mpls
            if mpls is not None:
                labels = tuple(
                    (mpls.mpls_label(j), mpls.mpls_ttl(j))
                    for j in range(mpls.mpls_count)
                )
                labels = _label_pool.setdefault(labels, labels)
        self._labels = labels

    def __str__(self) -> str:

        if not self._has_hop:
            return "*"

        lines: list[str] = []

        rtt_seconds = self._rtt if self._rtt is not None else 0
        src = self.src
        lines.append(f"{src:<15} {(rtt_seconds * 1000):.3f} ms")
        hop_reply_ttl = str(self.reply_ttl)
        if isinstance(src, ScamperAddr) and src.is_reserved():
            lines.append(" rsvd rTTLs=<" + hop_reply_ttl + ",*>")
        else:
            if self._ping_rttl is None:
                lines.append(" rTTLs=<" + hop_reply_ttl + ",*>")
            else:
                rttl = self._ping_rttl
                lines.append(" rTTLs=<" + hop_reply_ttl + "," + str(rttl) + ">")

        if self.is_ttl_exp():
            uturn = self.uturn()
            frpla = self.frpla()
            rtla = self.rtla()
            lines.append(
                " qttl="
                + str(self.icmp_q_ttl)
                + (
                    (" uturn=" + str(uturn) if uturn != 0 else "")
                    + (" frpla=" + str(frpla) if frpla > 0 else "")
                    + ((" rtla=" + str(rtla)) if rtla > 0 else "")
                )
            )

        if self.is_mpls():
            lines.append(
                " [MPLS"
                + (
                    (",EXP" if self.is_exp() else "")
                    + (",OPA" if self.is_opa() else "")
                    + (",IMP" if self.is_imp() else "")
                    + (",INV" if self.is_inv() else "")
                    + (",LSR" if self.is_intern() else "")
                    + (",EGR" if self.is_egr() else "")
                    + (",ING" if self.is_ingr() else "")
                )
            )

            # trigger and signatures
            lines.append(self.disc_str())
            if self.is_inferred():
                lines.append(",INF")
            else:
                # implicit signatures
                lines.append(
                    (",QTTL" if self.is_imp_qt() else "")
                    + (",UTURN" if self.is_imp_ut() else "")
                )

            # discovery method
            if self.is_rev():
                if self.is_dpr():
                    lines.append(",DPR")
                elif self.is_brpr():
                    lines.append(",BRPR")
                lines.append(f",step={self._iteration}")

            lines.append("]")

        labels = self._labels
        if labels:
            mlabel, mttl = labels[0]
            lines.append(" Labels " + str(mlabel) + " mTTL=" + str(mttl))
            for mlabel, mttl in labels[1:]:
                lines.append(" | " + str(mlabel) + " mTTL=" + str(mttl))

        return "".join(lines)

    def summary(self) -> str:

        # Return string of IP addr | tunnel type | node type | revelation type | discovery type | label "
        line = [f"{self.src}"]
        if self.is_mpls():
            # Tunnel type
            if self.is_exp():
                line.append("EXP")
            elif self.is_inv():
                line.append("INV")
            elif self.is_opa():
                line.append("OPA")
            elif self.is_imp():
                line.append("IMP")
            else:
                line.append("")

            # Node type
            if self.is_egr():
                line.append("EGR")
            elif self.is_ingr():
                line.append("ING")
            elif self.is_intern():
                line.append("LSR")
            else:
                line.append("")

            # Revelation Type

            if self.is_rev():
                if self.is_brpr():
                    line.append("BRPR")
                elif self.is_dpr():
                    line.append("DPR")
                else:
                    line.append("")
            else:
                line.append("")

            # Discovery Type

            line.append(self.disc_str())

            # label
            if self._labels:
                label = ",".join([f"{lbl}" for lbl, _ in self._labels])
            else:
                label = ""
            line.append(label)

        return "|".join(line)

    def process_ping(
        self,
        rttl: int | None,
        queue: deque[Test],
        trace: TntTrace,
        tracetests: TraceTests,
        pings: PingTests,
    ) -> None:
        # A hop that never answers the ping still releases the trace it blocks;
        # it just has no ping TTL, and every signature check handles None.
        if rttl is not None:
            self._ping_rttl = rttl
            self._er_ittl = ittl(rttl)
        if trace:
            trace.waiting -= 1
            if trace.can_identify():
                trace.identify(queue, tracetests, pings)
        # if self._iteration != 0:
        #     self._trace = None

    # scamper_trace_hop_disc_trig_print
    def disc_str(self) -> str:
        return (
            (",DUPIP" if self.is_dupip() else "")
            + (",RTLA" if self.is_rtla() else "")
            + (",FRPLA" if self.is_frpla() else "")
            + (",MTTL" if self.is_mttl() else "")
        )

    @property
    def src(self) -> ScamperAddr | None:
        return self._src

    def is_ttl_exp(self) -> bool | None:
        return self._ttl_exp

    @property
    def icmp_q_ttl(self) -> int | None:
        return self._q_ttl

    @property
    def mpls_count(self) -> int:
        labels = self._labels
        return len(labels) if labels else 0

    @property
    def probe_ttl(self) -> int | None:
        return self._probe_ttl

    @property
    def reply_ttl(self) -> int | None:
        return self._reply_ttl

    @property
    def ping_rttl(self) -> int | None:
        return self._ping_rttl

    @ping_rttl.setter
    def ping_rttl(self, value: int | None):
        self._ping_rttl = value
        self._er_ittl = ittl(value) if value is not None else None

    @property
    def er_ittl(self) -> int | None:
        return self._er_ittl

    @er_ittl.setter
    def er_ittl(self, value: int | None):
        self._er_ittl = value

    # def is_juniper_imp(self) -> bool:
    #     # er_rttl = self._ping_rttl
    #     if self._ping_rttl is None:
    #         return False
    #     # er_ittl = ittl(er_rttl)
    #     # te_rttl = self.reply_ttl
    #     if self._te_rttl is None:
    #         return False
    #     # te_ittl = ittl(te_rttl)
    #     return self._te_ittl == 255 and self._er_ittl == 64

    # def rtla(self) -> int:
    #     # The ping reply TTL must be available
    #     er_rttl = self._ping_rttl
    #     if er_rttl is None:
    #         return 0
    #     # er_ittl = ittl(er_rttl)
    #     # te_rttl = self.reply_ttl
    #     if self._te_rttl is None:
    #         return 0
    #     # te_ittl = ittl(te_rttl)
    #     # Router must be <255,X> with X <= 128 @@@
    #     if self._te_ittl != 255 or self._er_ittl == 255:
    #         return 0
    #     nb_hops_return_te = self._te_ittl - self._te_rttl + 1
    #     nb_hops_return_er = self._er_ittl - er_rttl + 1
    #     return nb_hops_return_te - nb_hops_return_er

    # def frpla(self) -> int:
    #     te_rttl = self.reply_ttl
    #     if te_rttl is None:
    #         return 0
    #     # te_ittl = ittl(te_rttl)
    #     nb_hops_forward = self.probe_ttl
    #     if nb_hops_forward is None:
    #         return 0
    #     nb_hops_return = self._te_ittl - te_rttl + 1
    #     return nb_hops_return - nb_hops_forward

    # def uturn(self) -> int:
    #     # The ping reply TTL must be available
    #     er_rttl = self._ping_rttl
    #     if er_rttl is None:
    #         return 0
    #     # er_ittl = ittl(er_rttl)
    #     te_rttl = self.reply_ttl
    #     if te_rttl is None:
    #         return 0
    #     # te_ittl = ittl(te_rttl)
    #     nb_hops_return_te = self._te_ittl - te_rttl + 1
    #     if self._er_ittl is None or er_rttl is None:
    #         print(f"Error! er_ittl: {self._er_ittl}, er_rttl: {er_rttl}",file=sys.stderr)
    #     nb_hops_return_er = self._er_ittl - er_rttl + 1
    #     return nb_hops_return_te - nb_hops_return_er

    def is_juniper_imp(self) -> bool:
        if self._ping_rttl is None or self._te_ittl is None:
            return False
        return self._te_ittl == 255 and self._er_ittl == 64

    def rtla(self) -> int:
        # The ping reply TTL must be available
        er_rttl = self._ping_rttl
        te_rttl = self._reply_ttl
        if er_rttl is None or te_rttl is None:
            return 0
        te_ittl = self._te_ittl
        er_ittl = self._er_ittl
        # Router must be <255,X> with X <= 128 @@@
        if te_ittl != 255 or er_ittl == 255:
            return 0
        return (te_ittl - te_rttl) - (er_ittl - er_rttl)

    def frpla(self) -> int:
        te_rttl = self._reply_ttl
        nb_hops_forward = self._probe_ttl
        if te_rttl is None or nb_hops_forward is None:
            return 0
        return (self._te_ittl - te_rttl + 1) - nb_hops_forward

    def uturn(self) -> int:
        # The ping reply TTL must be available
        er_rttl = self._ping_rttl
        te_rttl = self._reply_ttl
        if er_rttl is None or te_rttl is None:
            return 0
        return (self._te_ittl - te_rttl) - (self._er_ittl - er_rttl)

    def clear_type_lsr(self) -> None:
        self._types &= (
            TNTHOP_EXP | TNTHOP_IMP_QT | TNTHOP_IMP_UT | TNTHOP_OPA | TNTHOP_INV
        )

    def clear_types(self) -> None:
        self._types = 0

    def set_type(self, hop_type: int) -> None:
        self._types |= hop_type

    def is_ingr(self) -> bool:
        return bool(self._types & TNTHOP_INGR)

    def is_egr(self) -> bool:
        return bool(self._types & TNTHOP_EGR)

    def is_intern(self) -> bool:
        return bool(self._types & TNTHOP_INTERN)

    def is_exp(self) -> bool:
        return bool(self._types & TNTHOP_EXP)

    def is_imp_qt(self) -> bool:
        return bool(self._types & TNTHOP_IMP_QT)

    def is_imp_ut(self) -> bool:
        return bool(self._types & TNTHOP_IMP_UT)

    def is_imp(self) -> bool:
        return bool(self._types & (TNTHOP_IMP_QT | TNTHOP_IMP_UT))

    def is_opa(self) -> bool:
        return bool(self._types & TNTHOP_OPA)

    def is_inv(self) -> bool:
        return bool(self._types & TNTHOP_INV)

    def is_opa_egr(self) -> bool:
        return bool(self._types & TNTHOP_OPA and self._types & TNTHOP_EGR)

    def is_mpls(self) -> bool:
        return self.is_ingr() or self.is_egr() or self.is_intern()

    def is_inferred(self) -> bool:
        if not self._types & TNTHOP_INTERN:
            return False

        return not self._types & (
            TNTHOP_INV | TNTHOP_OPA | TNTHOP_IMP_UT | TNTHOP_IMP_QT | TNTHOP_EXP
        )

    def clear_disc_trig(self) -> None:
        self._disc &= TNTDISC_FRPLA | TNTDISC_RTLA | TNTDISC_DUP_IP | TNTDISC_MTTL

    def set_disc(self, hop_disc: int) -> None:
        self._disc |= hop_disc

    def is_rev(self) -> bool:
        return bool(self._disc & TNTDISC_REV)

    def is_dpr(self) -> bool:
        return bool(self._disc & TNTDISC_DPR)

    def is_brpr(self) -> bool:
        return bool(self._disc & TNTDISC_BRPR)

    def is_dupip(self) -> bool:
        return bool(self._disc & TNTDISC_DUP_IP)

    def is_rtla(self) -> bool:
        return bool(self._disc & TNTDISC_RTLA)

    def is_frpla(self) -> bool:
        return bool(self._disc & TNTDISC_FRPLA)

    def is_mttl(self) -> bool:
        return bool(self._disc & TNTDISC_MTTL)

    # scamper_trace_hop_disc_trig_mflags_set
    def mpls_disc_trigger_set(self, tunt: TunnelTest) -> None:
        if tunt.trigger_type == Trigger.RTLA:
            self.set_disc(TNTDISC_RTLA)
        elif tunt.trigger_type == Trigger.FRPLA:
            self.set_disc(TNTDISC_FRPLA)
        elif tunt.trigger_type == Trigger.DUP_IP:
            self.set_disc(TNTDISC_DUP_IP)
        elif tunt.trigger_type == Trigger.MTTL:
            self.set_disc(TNTDISC_MTTL)

    # scamper_trace_hop_tunnel_type_mflag_set
    def mpls_type_trigger_set(self, tunt: TunnelTest) -> None:
        if tunt.trigger_type == Trigger.MTTL:
            self.set_type(TNTHOP_OPA)
        else:
            self.set_type(TNTHOP_INV)

    # scamper_trace_hop_mpls_flags_set
    # Update the MPLS flags of an LSR depending on the tunnel test state
    def mpls_flags_set(self, tunt: TunnelTest) -> None:
        self._iteration = tunt.iteration
        self.set_disc(TNTDISC_REV)
        self.set_type(TNTHOP_INTERN)
        # update the trigger
        self.mpls_disc_trigger_set(tunt)
        self.mpls_type_trigger_set(tunt)
        # update the revelation mode
        if tunt.rev_mode == RevMode.DPR:
            self.set_disc(TNTDISC_DPR)
        elif tunt.rev_mode == RevMode.BRPR:
            self.set_disc(TNTDISC_BRPR)
        # XXX: buddy_status

    # triggers 1/2
    def process_mplsext(self, prev: TntHop | None) -> None:
        # flag as MPLS hop
        self.set_type(TNTHOP_INTERN)

        # triggers 1/2: labels -> Explicit/opaque depending
        # on the MPLS TTL for the top label
        # mplsext = self.mpls_ext
        if self._labels:
            mttl = self._labels[0][1]
            if mttl is not None:
                if mttl > 236 and mttl < 255:
                    self.set_type(TNTHOP_OPA)
                else:
                    self.set_type(TNTHOP_EXP)

        # identify ingress
        if prev is not None and not prev.is_intern():
            if prev.is_egr() and not prev.is_juniper_imp():
                # if hop tagged as ingress and egress, it could be
                # implicit
                prev.clear_types()
                prev.set_type(TNTHOP_INTERN)
                self.clear_disc_trig()
            else:
                # otherwise, should be a real ingress
                prev.set_type(TNTHOP_INGR)
                if self.is_opa():
                    prev.set_type(TNTHOP_OPA)
                    prev.set_disc(TNTDISC_MTTL)
                else:
                    prev.set_type(TNTHOP_EXP)

    # trigger 3
    def process_qttl(self, prev: TntHop | None, prev2: TntHop | None):
        # flag the hop
        self.set_type(TNTHOP_INTERN | TNTHOP_IMP_QT)

        # identify the entry of the tunnel
        if self.icmp_q_ttl != 2:
            return

        # First LSR
        if (
            prev is not None
            and prev.icmp_q_ttl is not None
            and prev.icmp_q_ttl <= 1
            and not prev.is_intern()
            and not prev.is_opa_egr()
        ):
            # Flag the first LSR
            prev.clear_type_lsr()
            prev.set_type(TNTHOP_INTERN | TNTHOP_IMP_QT)
        elif (
            prev is None
            and prev2 is not None
            and not prev2.is_intern()
            and not prev2.is_ingr()
            and (not prev2.is_egr() or prev2.is_juniper_imp())
        ):
            # ingress hop
            prev2.clear_types()
            prev2.set_type(TNTHOP_INTERN | TNTHOP_IMP_QT)
            prev2.set_type(TNTHOP_INGR)

    def process_egr(
        self, prev: TntHop | None, prev2: TntHop | None, dst: ScamperAddr | None
    ):
        if prev is not None:
            # previous hop must be an LSR
            if not prev.is_intern():
                return

            if prev.is_exp():
                self.set_type(TNTHOP_EGR | TNTHOP_EXP)
            elif prev.is_imp():
                # for implicit tunnels, egress is one hop after qTTL <= 1
                self.set_type(TNTHOP_IMP_QT)
                if self.src == dst or (
                    (prev.icmp_q_ttl and prev.icmp_q_ttl <= 1) and prev.src != self.src
                ):
                    self.set_type(TNTHOP_EGR)
                else:
                    self.set_type(TNTHOP_INTERN)
            elif prev.is_opa():
                prev.clear_type_lsr()
                prev.set_type(TNTHOP_EGR)
        elif (prev2 is not None and prev2.is_imp()) and (prev2.icmp_q_ttl is not None and prev2.icmp_q_ttl > 1):
            # if prev2.is_imp() and prev2.icmp_q_ttl > 1:
            self.set_type(TNTHOP_EGR | TNTHOP_IMP_QT)


class Tunnel:
    def __init__(self, start_addr: ScamperAddr, next_addr: ScamperAddr):
        self._start_addr = start_addr
        self._next_addr = next_addr
        self._lsp: list[TntHop | None] = []
        self._status = 0
        self._tunnel_type: int
        # self._timestamp = datetime.datetime.now().timestamp() XXX: Does this ever get used??

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Tunnel):
            return NotImplemented

        return (
            self._start_addr == other._start_addr
            and self._next_addr == other._next_addr
        )

    def __hash__(self) -> int:
        return hash((self._start_addr, self._next_addr))

    def __len__(self) -> int:
        return len(self._lsp)

    @property
    def lsp(self) -> list[TntHop | None]:
        return self._lsp

    @lsp.setter
    def lsp(self, value: list[TntHop | None]):
        self._lsp = value

    @property
    def start_addr(self) -> ScamperAddr:
        return self._start_addr

    @start_addr.setter
    def start_addr(self, value: ScamperAddr):
        self._start_addr = value

    @property
    def next_addr(self) -> ScamperAddr:
        return self._next_addr

    @next_addr.setter
    def next_addr(self, value: ScamperAddr):
        self._next_addr = value

    @property
    def tunnel_type(self) -> int:
        return self._tunnel_type

    @tunnel_type.setter
    def tunnel_type(self, value: int):
        self._tunnel_type = value

    # add the discovered hops to the tunnel structure stored in the tunnel test
    def add(self, lsrs: list[TntHop | None]) -> None:
        # check if hops were discovered
        if len(lsrs) == 0:
            return

        to_add = lsrs.copy()
        to_add.reverse()

        if len(to_add) == len(self._lsp):
            for i in range(len(to_add)):
                a = to_add[i]
                l = self._lsp[i]
                if a is None:
                    continue
                if l is None:
                    self._lsp[i] = a
                    continue
                if a.src == l.src:
                    continue
            return

        # avoid adding duplicate lsr sequences to the tunnel
        for hop in lsrs:
            srcs = [lsr.src if lsr is not None else None for lsr in self._lsp]
            src_add = [lsr.src if lsr is not None else None for lsr in lsrs]
            src_add.reverse()

            in_tun = False
            for idx in range(len(srcs) - len(src_add) + 1):
                if srcs[idx : idx + len(src_add)] == src_add:
                    in_tun = True
                    break

            if not in_tun:
                self._lsp.insert(0, hop)

    def __str__(self):
        tunstr = ""
        for hop in self._lsp:
            if hop:
                tunstr += f"{hop.summary()}|{self.start_addr}|{self.next_addr}\n"
        return tunstr


class PingTests:
    class _PingState(Enum):
        NOT_PROBED = 0
        PROBING = 1
        PROBED = 2

    class _PingResult:
        def __init__(self) -> None:
            self._state = PingTests._PingState(0)
            self._rttl: int | None = None
            # self._timestamp = None  # type: float | None
            #

        @property
        def rttl(self) -> int | None:
            return self._rttl

        @rttl.setter
        def rttl(self, value: int | None):
            self._rttl = value

        @property
        def state(self) -> PingTests._PingState:
            return self._state

        @state.setter
        def state(self, value: PingTests._PingState):
            self._state = value

    def __init__(self) -> None:
        self._pings: dict[ScamperAddr, PingTests._PingResult] = {}
        # addr -> flat [hop, trace, hop, trace, ...]: a list of pairs costs
        # a tuple per hop and a deque costs ~600 bytes per address.
        self._blocked: dict[ScamperAddr, list[TntHop | TntTrace]] = {}

    def process(self, ping: ScamperPing) -> None:

        if not ping.dst:
            return

        rttls: dict[int, int] = {}
        rttl_freq = 0
        rttl = 0
        for reply in ping:
            if reply.is_icmp_echo_reply():
                if not reply.reply_ttl:
                    continue
                if reply.reply_ttl not in rttls:
                    rttls[reply.reply_ttl] = 0
                rttls[reply.reply_ttl] += 1
        for ttl in sorted(rttls):
            if rttls[ttl] > rttl_freq:
                rttl = ttl
                rttl_freq = rttls[ttl]

        if ping.dst not in self._pings:
            self._pings[ping.dst] = PingTests._PingResult()
        if rttl_freq > 0:
            self._pings[ping.dst].rttl = rttl
        self._pings[ping.dst].state = PingTests._PingState.PROBED

    def is_probed(self, addr: ScamperAddr) -> bool:
        if addr not in self._pings:
            return False

        return self._pings[addr].state == PingTests._PingState.PROBED

    def get_rttl(self, addr: ScamperAddr | None) -> int | None:

        if addr == None or addr not in self._pings:
            return None
        return self._pings[addr].rttl

    def block(self, addr: ScamperAddr, hop: TntHop, trace: TntTrace) -> None:
        blocked = self._blocked.get(addr)
        if blocked is None:
            blocked = self._blocked[addr] = []
        blocked.append(hop)
        blocked.append(trace)

    def blocked(self, addr: ScamperAddr | None) -> Iterator[tuple[TntHop, TntTrace]]:
        if addr == None or addr not in self._blocked:
            return
        blocked = self._blocked[addr]
        i = 0
        # entries added while yielding (by identify) are picked up too
        while i < len(blocked):
            yield blocked[i], blocked[i + 1]  # type: ignore[misc]
            blocked[i] = blocked[i + 1] = None  # type: ignore[call-overload]
            i += 2
        del self._blocked[addr]

    def __len__(self) -> int:
        return len(self._pings)


class TraceTests:
    def __init__(self):
        self._traces: dict[tuple[ScamperAddr, str], ScamperTrace] = {}
        self._waiting: dict[tuple[ScamperAddr, str], list[int]] = {}

    def get_trace(self, addr: ScamperAddr, vp: str) -> ScamperTrace | None:
        return self._traces.get((addr, vp))

    def add_trace(self, trace: ScamperTrace, vp: str) -> list[int]:
        if not trace.dst:
            return []
        if trace.dst:
            self._traces[(trace.dst, vp)] = trace
        userids = self._waiting.pop((trace.dst, vp), None)
        if not userids:
            userids = []
        return userids

    def add_waiting(self, dst: ScamperAddr, vp: str, userid: int) -> bool:

        if self._waiting.get((dst, vp)):
            logger.debug(
                f"Adding userid {userid} to existing test for {dst} on vp {vp}"
            )
            self._waiting[(dst, vp)].append(userid)
            return True
        else:
            logger.debug(f"New test with userid {userid} for {dst} on vp {vp}")
            self._waiting[(dst, vp)] = [userid]
            return False


def get_trace_vp(trace: ScamperTrace) -> str:
    if not trace.list or not trace.list.monitor:
        return "UNKNOWN"
    else:
        return trace.list.monitor.split(".")[0]


class TntTrace:
    __slots__ = (
        "_dst",
        "_hop_count",
        "_hops",
        "_identify_called",
        "_src",
        "_tests",
        "_userid",
        "_vp",
        "_waiting",
    )

    def __init__(self, trace: ScamperTrace, userid: int | None = None):
        vp = get_trace_vp(trace)
        self._vp = sys.intern(vp)
        hop_count = 0
        hops_dict: dict[int, TntHop] = {}
        for i, hop in enumerate(trace.hops()):
            hop_count += 1
            if hop is not None:
                hops_dict[i] = TntHop(hop, self, vp)
        self._hop_count = hop_count
        self._hops: dict[int, TntHop] = hops_dict
        self._tests: list[TunnelTest] | None = None
        self._waiting = 0
        self._identify_called = False
        if userid:
            self._userid = userid
        else:
            self._userid = trace.userid
        self._src = trace.src
        self._dst = trace.dst

    def __str__(self):
        lines: list[str] = []
        lines.append("trace from " + str(self.src) + " to " + str(self.dst) + "\n")
        # txt = ""
        for i in range(self.firsthop - 1, self.hop_count):
            hop = self.hop(i)
            next_hop = self.hop(i + 1)

            # print out regular traceroute hop
            lines.append((f"{i + 1:3} ") + ("*" if hop is None else str(hop)) + "\n")

            # print out inferred tunnel hops if there are hops to print
            if hop is None or next_hop is None:
                continue
            # tun = Tunnel(hop.src, next_hop.src)
            key = (hop.src, next_hop.src)
            if key not in tunnels:
                continue
            tun = tunnels[key]
            for j, lsr in enumerate(tun.lsp):
                lines.append(f"H{j + 1}")
                lines.append(("*" if lsr is None else str(lsr)) + "\n")
        lines.append("\n")
        return "".join(lines)

    # record the explicit and implicit tunnels visible in this trace
    def collect_visible_tunnels(self) -> None:
        get = self._hops.get
        run: list[TntHop] = []
        run_start = 0

        def flush(end: int) -> None:
            if not run:
                return
            ingress = get(run_start - 1)
            egress = get(end)
            if (
                ingress is None
                or egress is None
                or ingress.src is None
                or egress.src is None
                or not ingress.is_ingr()
                or not egress.is_egr()
            ):
                return
            key = (ingress.src, egress.src)
            # Keys that also turn out to be revealed tunnels are dropped when
            # the results are printed, as `tunnels` may still be growing now.
            # The trace with the lowest userid is the one recorded, so the
            # result does not depend on the order traces complete in.
            if key in visible_tunnels and visible_owner[key] <= self._userid:
                return
            tun = Tunnel(ingress.src, egress.src)
            tun.lsp = list(run)
            tun.tunnel_type = (
                TUNNELTYPE_EXP if any(h.is_exp() for h in run) else TUNNELTYPE_IMP
            )
            visible_tunnels[key] = tun
            visible_owner[key] = self._userid

        for i in range(self.hop_count):
            hop = get(i)
            if (
                hop is not None
                and hop.is_intern()
                and (hop.is_exp() or hop.is_imp())
                and not hop.is_opa()
                and not hop.is_inv()
            ):
                if not run:
                    run_start = i
                run.append(hop)
            else:
                flush(i)
                run = []
        flush(self.hop_count)

    # get list of unique addresses observed in the traceroute
    def addrs(self) -> set[ScamperAddr]:
        addrs: set[ScamperAddr] = set()
        for hop in self.hops:
            if hop is not None and hop.src is not None:
                addrs.add(hop.src)
        return addrs

    # get the first hop probed in the traceroute
    @property
    def firsthop(self) -> int:
        for i, hop in enumerate(self.hops):
            if hop is not None:
                return i + 1
        return 1

    @property
    def is_mpls(self) -> bool:
        for hop in self.hops:
            if hop is not None and hop.is_mpls():
                return True
        return False

    # get the maximum TTL probed
    # @property
    # def hop_count(self) -> int:
    #     return len(self._hops)

    @property
    def hop_count(self) -> int:
        return self._hop_count

    @property
    def src(self) -> ScamperAddr | None:
        return self._src

    @property
    def dst(self) -> ScamperAddr | None:
        return self._dst

    @property
    def userid(self) -> int:
        return self._userid

    # get the hop for a given TTL
    def hop(self, i: int) -> TntHop | None:
        return self._hops.get(i, None)
        if i < 0 or i >= len(self._hops):
            return None
        return self._hops[i]

    @property
    def hops(self) -> Iterator[TntHop | None]:
        for i in range(self._hop_count):
            yield self._hops.get(i)

    @property
    def real_hops(self) -> Iterator[TntHop]:
        for hop in self.hops:
            if hop != None:
                yield hop

    @property
    def vp(self) -> str:
        return self._vp

    @property
    def waiting(self) -> int:
        return self._waiting

    @waiting.setter
    def waiting(self, value: int):
        self._waiting = value

    # queue an invisible/opaque tunnel test for a TNT test
    def tunnel_test_add(
        self,
        start_addr: ScamperAddr,
        next_addr: ScamperAddr,
        start_ttl: int,
        trigger_type: Trigger,
        userid: int,
        ingress_status: IngressStatus,
        queue: deque[Test],
        tracetests: TraceTests,
    ) -> ScamperTrace | None:
        tunnel_test = TunnelTest(
            start_addr, next_addr, next_addr, trigger_type, userid, ingress_status
        )

        if self._tests is None:
            self._tests = []
        self._tests.append(tunnel_test)

        # Every test is balanced by the decrement in process_trace, whether the
        # trace is already available or still has to be probed.
        self.waiting += 1

        t = tracetests.get_trace(next_addr, self.vp)
        if t:
            return t

        elif not tracetests.add_waiting(next_addr, self.vp, self.userid):
            test = Test("trace", next_addr, vp=self.vp)
            test.start_ttl = start_ttl
            test.userid = userid
            queue.append(test)

    def can_identify(self) -> bool:
        return self._waiting == 0 and self._identify_called is False

    # identify MPLS tunnels and LSRs, if explicit, implicit, or opaque
    def identify(self, queue: deque[Test], tracetests: TraceTests, pings: PingTests):
        self._identify_called = True
        get = self._hops.get
        for i in range(self.firsthop - 1, self.hop_count):
            hop = get(i)
            prev_hop = get(i - 1)
            prev2_hop = get(i - 2)

            # get hop if any response
            if hop is None:
                # check if previous hop is not opaque
                if prev_hop is not None and prev_hop.is_opa():
                    prev_hop.clear_type_lsr()
                    prev_hop.set_type(TNTHOP_EGR)
                continue

            if hop.is_ttl_exp():
                if hop.mpls_count > 0:
                    # trigger 1/2: use mplsext included in response
                    hop.process_mplsext(prev_hop)
                    continue

                if hop.icmp_q_ttl is not None and (
                    hop.icmp_q_ttl > 1 and hop.icmp_q_ttl != 255
                ):
                    # trigger 3: q-TTL > 1 -> Implicit
                    hop.process_qttl(prev_hop, prev2_hop)
                    continue

            # identify egress hops for explicit, implicit, and opaque tunnels
            hop.process_egr(prev_hop, prev2_hop, self._dst)

        # special loop for invisible tunnels, mandatory due to
        # potential overlap with implicit tunnels
        for i in range(self.firsthop - 1, self.hop_count):
            hop = get(i)
            prev_hop = get(i - 1)

            # get hop if any public response, not involved in another tunnel
            if (
                hop is None
                or hop.src is None
                or hop.src.is_reserved()
                or hop.is_intern()
            ):
                continue

            # duplicate IP address
            if prev_hop is not None and prev_hop.src == hop.src:
                # first IP is already tagged for another tunnel
                if prev_hop.is_egr() or prev_hop.is_intern():
                    continue
                ingress_hop = get(i - 2)
                start_hop = get(i - 3)
            else:
                ingress_hop = prev_hop
                start_hop = get(i - 2)

            # ingress cannot be inside an implicit or explicit tunnel
            if ingress_hop is not None and not hop.is_opa() and ingress_hop.is_intern():
                continue

            # get the start and ingress hops
            if ingress_hop is None:
                if (
                    start_hop is None
                    or start_hop.src is None
                    or start_hop.src.is_reserved()
                ):
                    continue
                start_addr = start_hop.src
                ingress_status = IngressStatus.NULL
                tmp_hop = start_hop
            else:
                if ingress_hop.src is None or ingress_hop.src.is_reserved():
                    continue
                start_addr = ingress_hop.src
                ingress_status = IngressStatus.START
                tmp_hop = ingress_hop

            # get the probing start TTL
            if tmp_hop.probe_ttl is not None and tmp_hop.probe_ttl > 2:
                start_ttl = tmp_hop.probe_ttl - 2
            else:
                start_ttl = 1

            # ingress and egress are the same router
            if start_addr == hop.src:
                continue

            if isinstance(start_addr, str):
                continue

            # an opaque tunnel is found
            if hop.is_opa_egr():
                t = self.tunnel_test_add(
                    start_addr,
                    hop.src,
                    start_ttl,
                    Trigger.MTTL,
                    self._userid,
                    ingress_status,
                    queue,
                    tracetests,
                )
                if t:
                    self.process_trace(t, pings, queue)
                continue

            # Egress can not be already an egress for another tunnel
            # Triggers are computed on time-exceeded messages
            if hop.is_egr() or not hop.is_ttl_exp():
                continue

            # Trigger 4: Duplicate IP address -> Invisible, UHP
            if prev_hop is not None and prev_hop.src == hop.src:
                t = self.tunnel_test_add(
                    start_addr,
                    hop.src,
                    start_ttl,
                    Trigger.DUP_IP,
                    self._userid,
                    ingress_status,
                    queue,
                    tracetests,
                )
                if t:
                    self.process_trace(t, pings, queue)
                continue

            # test if potential egress is not a duplicate IP
            n_hop = get(i + 1)
            if n_hop is not None and n_hop.is_ttl_exp() and n_hop.src == hop.src:
                continue

            # Trigger 5: RTLA -> Invisible
            if hop.rtla() >= 1:
                t = self.tunnel_test_add(
                    start_addr,
                    hop.src,
                    start_ttl,
                    Trigger.RTLA,
                    self._userid,
                    ingress_status,
                    queue,
                    tracetests,
                )
                if t:
                    self.process_trace(t, pings, queue)
                continue

            # Trigger 6: FRPLA -> Invisible
            if hop.frpla() >= 3:
                t = self.tunnel_test_add(
                    start_addr,
                    hop.src,
                    start_ttl,
                    Trigger.FRPLA,
                    self._userid,
                    ingress_status,
                    queue,
                    tracetests,
                )
                if t:
                    self.process_trace(t, pings, queue)
                continue

    def find_tunnel_test(self, target_addr: ScamperAddr | None) -> TunnelTest | None:
        if not isinstance(target_addr, ScamperAddr):
            raise TypeError("invalid target_addr")
        if self._tests:
            for test in self._tests:
                if test.target_addr == target_addr:
                    return test
        return None

    def process_trace(
        self, trace: ScamperTrace, pings: PingTests, queue: deque[Test]
    ) -> None:

        # check if the target was reached
        tunt = self.find_tunnel_test(trace.dst)
        if tunt is None:
            return
        self.waiting -= 1
        hop = trace.hop(trace.hop_count - 1)
        if hop is None:
            return
        if hop.src != tunt.target_addr:
            return

        start_hop = None
        for i in range(trace.firsthop - 1, trace.hop_count):
            hop = trace.hop(i)
            nxthop = trace.hop(i + 1)
            if hop is not None and hop.src == tunt.start_addr:
                start_hop = i
                if nxthop is not None and nxthop.src == tunt.start_addr:
                    start_hop = i + 1
                break

        # the end of the trace is reached, the ingress was not found
        if start_hop is None:
            return

        # check if the start address is the ingress address
        if tunt.ingress_status == IngressStatus.NULL:
            start_hop += 1

        # the next hop is the target, no LSR was revealed
        if start_hop >= trace.hop_count - 2:
            return

        # push the new LSRs in the list, in reverse order
        lsrs: list[TntHop | None] = []
        new_addrs: list[ScamperAddr | None] = []
        for i in range(start_hop + 1, trace.hop_count - 1):
            hop = trace.hop(i)
            new_addrs.append(hop.src if hop else None)
            tnthop = None
            if hop is not None:
                tnthop = TntHop(hop, self, self.vp)
            lsrs.insert(0, tnthop)
        # logger.debug(
        #     f"Src: {trace.src}, dst: {trace.dst}, found LSRS: {[lsr.src if lsr else '*' for lsr in lsrs]} vs new addrs: {new_addrs}\n"
        # )

        # check if BRPR or DPR step
        nlsrs = len(lsrs)

        if nlsrs == 1:
            tunt.rev_mode = RevMode.BRPR
        elif nlsrs > 2:
            tunt.rev_mode = RevMode.DPR
        else:
            tunt.rev_mode = RevMode.DPR
            if (
                lsrs[0] is not None
                and lsrs[1] is not None
                and lsrs[0].src == lsrs[1].src
            ):
                tunt.rev_mode = RevMode.BRPR

        # tun = Tunnel(tunt._start_addr, tunt._next_addr)
        key = (tunt.start_addr, tunt.next_addr)
        if key not in tunnels:
            tun = Tunnel(tunt.start_addr, tunt.next_addr)
            tunnels[key] = tun
        else:
            tun = tunnels[key]
        tun.add(lsrs)

        # Update ingress/egress/LH MPLS flags
        for j in range(self.firsthop - 1, self.hop_count):
            ing = self.hop(j)
            egr = self.hop(j + 1)
            if ing is None or egr is None:
                continue
            if ing.src != tunt.start_addr or egr.src != tunt.next_addr:
                continue
            ing.mpls_disc_trigger_set(tunt)
            ing.mpls_type_trigger_set(tunt)
            ing.set_type(TNTHOP_INGR)
            egr.mpls_disc_trigger_set(tunt)
            egr.mpls_type_trigger_set(tunt)
            egr.set_type(TNTHOP_EGR)
            break

        # update the MPLS flags of an LSR depending on the tunnel test state
        for tnthop in lsrs:
            if isinstance(tnthop, TntHop):
                tnthop.mpls_flags_set(tunt)

        # schedule pings to the hops that are part of this LSP
        process_hops_pings(self, lsrs.__iter__(), pings, queue, vp=self.vp)

        return

    def check_uturn(self) -> None:
        if self.hop_count - self.firsthop < 2:
            return
        UTURN_THRESHOLD = 3
        get = self._hops.get
        usum = 0
        next_egress_status = False
        pending_hops: deque[TntHop] = deque()
        # for i in range(self.firsthop - 1, self.hop_count):
        for i, hop in enumerate(self.hops):
            # hop = get(i)
            if hop is None:
                if usum == 0:
                    continue
                uturn = 0
                rtla = 0
            else:
                uturn = hop.uturn()
                rtla = hop.rtla()
            absuturn = abs(uturn)

            if (
                hop is not None
                and uturn != 0
                and rtla != uturn
                and not (
                    hop.is_intern() or hop.is_rev() or (hop.is_opa() and hop.is_egr())
                )
            ):
                # if not (
                #     hop.is_intern() or hop.is_rev() or (hop.is_opa() and hop.is_egr())
                # ):
                pending_hops.append(hop)

            if next_egress_status:
                if hop is not None and not (hop.is_intern() or hop.is_rev()):
                    # check for duplicate IP

                    tmp_hop = get(i - 1)

                    if tmp_hop is not None and (tmp_hop.src == self.src):
                        if hop.is_ingr():
                            hop.clear_type_lsr()
                        hop.set_type(TNTHOP_INTERN)
                        hop.set_type(TNTHOP_IMP_UT)
                        continue

                    if (absuturn < UTURN_THRESHOLD or rtla == uturn) and (
                        not hop.is_ingr() or not hop.is_juniper_imp()
                    ):
                        hop.set_type(TNTHOP_EGR)
                        hop.set_type(TNTHOP_IMP_UT)

                next_egress_status = False

            if hop is not None and (
                uturn == 0
                or rtla == uturn
                or i == self.hop_count - 1
                or (hop.is_intern() or hop.is_rev())
                or (hop.is_opa() and hop.is_egr())
            ):
                if usum >= UTURN_THRESHOLD:
                    if not (hop.is_opa() and hop.is_egr()) and not (
                        hop.is_intern() or hop.is_rev()
                    ):
                        next_egress_status = True
                    if not (hop.is_intern() or hop.is_rev()) and not (
                        hop.is_opa() and hop.is_egr()
                    ):
                        if hop.is_ingr() or hop.is_egr():
                            hop.clear_type_lsr()
                        hop.set_type(TNTHOP_IMP_UT)
                        if hop.src == self.dst:
                            hop.set_type(TNTHOP_EGR)
                        else:
                            hop.set_type(TNTHOP_INTERN)

                    found_ingress = False
                    while pending_hops:
                        tmp_hop = pending_hops.pop()
                        if not found_ingress:
                            if (
                                not tmp_hop.is_egr()
                                or (tmp_hop.is_opa() and tmp_hop.is_egr())
                                or not tmp_hop.is_juniper_imp()
                            ):
                                tmp_hop.set_type(TNTHOP_INGR)
                                tmp_hop.set_type(TNTHOP_IMP_UT)
                            found_ingress = True
                        else:
                            if tmp_hop.is_ingr() or tmp_hop.is_egr():
                                tmp_hop.clear_type_lsr()
                            tmp_hop.set_type(TNTHOP_INTERN)
                            tmp_hop.set_type(TNTHOP_IMP_UT)

                    # for j in range(i - 1, self.firsthop - 1, -1):
                    #     tmp_hop = get(j)
                    #     if tmp_hop is None or (tmp_hop.is_intern() or tmp_hop.is_rev()):
                    #         break
                    #     tmp_uturn = tmp_hop.uturn()
                    #     tmp_rtla = tmp_hop.rtla()
                    #     if tmp_uturn == 0 or tmp_rtla == tmp_uturn:
                    #         if (
                    #             not tmp_hop.is_egr()
                    #             or (tmp_hop.is_opa() and tmp_hop.is_egr())
                    #             or not tmp_hop.is_juniper_imp()
                    #         ):
                    #             tmp_hop.set_type(TNTHOP_INGR)
                    #             tmp_hop.set_type(TNTHOP_IMP_UT)
                    #         break
                    #     if tmp_hop.is_ingr() or tmp_hop.is_egr():
                    #         tmp_hop.clear_type_lsr()
                    #     tmp_hop.set_type(TNTHOP_INTERN)
                    #     tmp_hop.set_type(TNTHOP_IMP_UT)

                elif (
                    i == self.hop_count - 1
                    and absuturn >= UTURN_THRESHOLD
                    and rtla != uturn
                    and self.dst != hop.src
                    and not hop.is_intern()
                ):
                    hop.clear_type_lsr()
                    hop.set_type(TNTHOP_INTERN)
                    hop.set_type(TNTHOP_IMP_UT)
                usum = 0
                pending_hops.clear()
                continue
            usum += absuturn


class TntTests:
    def __init__(self) -> None:
        self._tests: dict[int, TntTrace] = {}

    def add(self, trace: TntTrace) -> None:
        self._tests[trace.userid] = trace

    def addall(self, traces: list[TntTrace]) -> None:
        for trace in traces:
            self.add(trace)

    def get(self, userid: int) -> TntTrace | None:
        if userid not in self._tests:
            return None
        return self._tests[userid]

    def tests(self) -> Iterator[TntTrace]:
        userids: dict[int, int] = {}
        for userid in self._tests:
            userids[userid] = 1
        for userid in sorted(userids.keys()):
            yield self._tests[userid]

    def __len__(self) -> int:
        return len(self._tests)


def is_reserved(addr: str) -> bool:
    ip = ScamperAddr(addr)
    return ip.is_reserved()


def dump_trace(trace: dict[str, Any]) -> None:
    txt = "trace [icmp-paris] from " + trace["src"] + " to " + str(trace["dst"]) + "\n"
    curr = 1
    inv = 0
    total = 0
    total_inv = 0
    prev_found = False
    if "hops" not in trace:
        return

    for hop in trace["hops"]:
        probe_ttl = hop["probe_ttl"]
        hop_types_mflag = hop["hop_types_mflags"]
        hop_disc_mflags = hop["hop_disc_mflags"]
        hop_mpls_iteration = hop["hop_mpls_iteration"]

        # Fill in missing hops
        for i in range(curr, probe_ttl):
            if inv == 0:
                txt += f"{i:3} *\n"
                if prev_found:
                    inv += 1
                    prev_found = False
            else:
                txt += f"H{inv}"
                inv += 1
                total_inv += 1
            curr += 1
            total += 1
        if hop_disc_mflags & 0x0100:
            if inv == 0:
                inv += 1

            line = f"H{inv}"
            inv += 1
            total_inv += 1
        else:
            if hop_disc_mflags & 0x0200:
                prev_found = True
            if (
                (hop_types_mflag & 0x80)
                and (
                    not (hop_types_mflag & 0x04)
                    or not (hop_types_mflag & 0x10 or hop_types_mflag & 0x20)
                )
                and (not (hop_types_mflag & 0x02) or inv == 0)
            ):
                inv += 1
            else:
                inv = 0
            line = f"{probe_ttl:3} "
        curr += 1
        total += 1

        line += f"{hop['addr']:<15} {float(hop['rtt']):.3f} ms"
        hop_reply_ttl = hop["reply_ttl"]
        ping_ttl = hop["hop_ping_rttl"]
        if is_reserved(hop["addr"]):
            line += " rsvd rTTLs=<" + str(hop_reply_ttl) + ",*>"
        else:
            if ping_ttl == 0:
                line += " rTTLs=<" + str(hop_reply_ttl) + ",*>"
            else:
                line += " rTTLs=<" + str(hop_reply_ttl) + "," + str(ping_ttl) + ">"

        reply_ittl = ittl(hop_reply_ttl)
        ping_ittl = ittl(ping_ttl)

        uturn = (
            (reply_ittl - hop_reply_ttl + 1) - (ping_ittl - ping_ttl + 1)
            if ping_ttl != 0
            else 0
        )
        frpla = (reply_ittl - hop_reply_ttl + 1) - probe_ttl
        rtla = (
            (reply_ittl - hop_reply_ttl + 1) - (ping_ittl - ping_ttl + 1)
            if reply_ittl == 255 and ping_ittl != 255
            else 0
        )
        if hop["icmp_type"] == 11 and hop["icmp_code"] == 0:
            line += " qttl=" + str(hop["icmp_q_ttl"])
            line += (" uturn=" + str(uturn)) if uturn != 0 else ""
            line += (" frpla=" + str(frpla)) if frpla > 0 else ""
            line += (" rtla=" + str(rtla)) if rtla > 0 else ""

        if hop_types_mflag & 0x01 or hop_types_mflag & 0x02 or hop_types_mflag & 0x04:
            line += " [MPLS"

            # Not internal
            if not hop_types_mflag & 0x04:
                line += ",EXP" if hop_types_mflag & 0x08 else ""
                line += ",OPA" if hop_types_mflag & 0x40 else ""
                line += (
                    ",IMP" if hop_types_mflag & 0x10 or hop_types_mflag & 0x20 else ""
                )
                line += ",INV" if hop_types_mflag & 0x80 else ""
            else:
                if hop_types_mflag & 0x10 or hop_types_mflag & 0x20:
                    line += ",IMP"
                elif hop_types_mflag & 0x40:
                    line += ",OPA"
                elif hop_types_mflag & 0x08:
                    line += ",EXP"
                elif hop_types_mflag & 0x80:
                    line += ",INV"
                line += ",LSR"

            line += ",EGR" if hop_types_mflag & 0x02 else ""
            line += ",ING" if hop_types_mflag & 0x01 else ""

            line += ",INCOMP?" if hop_disc_mflags & 0x0080 else ""

            if (hop_disc_mflags & 0x0000F == 0) and (hop_types_mflag & 0x80):
                line += ",BRTF"
            else:
                if hop_disc_mflags & 0x0004:
                    line += ",DUPIP"
                if hop_disc_mflags & 0x0002:
                    line += ",RTLA"
                if hop_disc_mflags & 0x0001:
                    line += ",FRPLA"
                if hop_disc_mflags & 0x0008:
                    line += ",MTTL"

            if ((hop_types_mflag & 0xF8) == 0) and (hop_types_mflag & 0x04):
                line += ",INF"
            else:
                if hop_types_mflag & 0x10:
                    line += ",QTTL"
                if hop_types_mflag & 0x20:
                    line += ",UTURN"

            if hop_disc_mflags & 0x0100:
                if hop_disc_mflags & 0x0010:
                    line += ",DPR"
                elif hop_disc_mflags & 0x0020:
                    line += ",BRPR"
                elif hop_disc_mflags & 0x0040:
                    line += ",BUD"
                else:
                    line += ",UNKN"
                line += f",step={hop_mpls_iteration}"
            line += "]"

        if "icmpext" in hop:
            ie = hop["icmpext"][0]
            if "mpls_labels" in ie:
                labels = ie["mpls_labels"]
                mc = len(labels)
                line += (
                    f" Labels {labels[0]['mpls_label']} mTTL={labels[0]['mpls_ttl']}"
                )
                for i in range(1, mc):
                    ext = labels[i]
                    line += f" | {ext['mpls_label']} mTTL={ext['mpls_ttl']}"

        line += "\n"
        txt += line

    for i in range(total + 1, trace["hop_count"] + 1):
        hopnum = i - total_inv
        txt += f"{hopnum:3} *\n"

    print(txt)


def _feedme(
    ctrl: ScamperCtrl[dict[ScamperInst, deque[Test]]],
    inst: ScamperInst,
    vps: dict[ScamperInst, deque[Test]],
):
    if inst not in vps:
        return
    if len(vps[inst]) == 0:
        return
    test = vps[inst].popleft()
    if test.dst.is_reserved() or test.dst.is_rfc1918():
        return
    if test.method == "trace":
        ctrl.do_trace(
            test.dst,
            firsthop=test.start_ttl,
            userid=test.userid,
            attempts=1,
            method="icmp-paris",
            inst=inst,
            sync=False,
            wait_timeout=5,
            squeries=5,
        )
    elif test.method == "ping":
        ctrl.do_ping(
            test.dst,
            sync=False,
            inst=inst,
            attempts=1,
            wait_timeout=1,
        )


def seed_traces(filelist: list[str]) -> Iterator[ScamperTrace]:
    for fname in filelist:
        with ScamperFile(fname, filter_types=[ScamperTrace]) as inf:
            for o in inf:
                if isinstance(o, ScamperTrace):
                    yield o


def print_visible_tunnels() -> None:
    for key in sorted(visible_tunnels, key=visible_owner.__getitem__):
        if key not in tunnels:
            print(visible_tunnels[key])


def finish_trace(trace: TntTrace, traces: dict[int, TntTrace]) -> None:
    """Retire a trace that is fully analysed and has no outstanding tests.

    Without annotated output nothing else reads the trace, so it can be freed
    right away instead of being held until the end of the run. Annotated
    output prints tunnels found later in the run, so those traces are kept.
    """
    if annotated or trace.waiting != 0 or trace.userid not in traces:
        return
    trace.check_uturn()
    trace.collect_visible_tunnels()
    del traces[trace.userid]


# One bz2 stream for the whole run: reopening the file per trace started a new
# compressor each time, which was slow and compressed poorly.
_annotated_out: bz2.BZ2File | None = None


def write_annotated(trace: TntTrace) -> None:
    global _annotated_out
    if not annotated:
        return
    if _annotated_out is None:
        _annotated_out = bz2.open(outdir / "annotated_traces.txt.bz2", "ab")
    _annotated_out.write(str(trace).encode("utf-8"))


def close_annotated() -> None:
    global _annotated_out
    if _annotated_out is not None:
        _annotated_out.close()
        _annotated_out = None


def _handle_result(
    o: ScamperTrace | ScamperPing,
    traces: dict[int, TntTrace],
    pings: PingTests,
    queue: deque[Test],
    ctrl: ScamperCtrl[dict[ScamperInst, deque[Test]]],
    instmap: dict[str, ScamperInst],
    probed: set[ScamperAddr],
    tracetests: TraceTests,
):

    ntraces = 0
    npings = 0
    if isinstance(o, ScamperTrace):
        ntraces += 1
        vp = get_trace_vp(o)

        if o.userid not in known_userids:
            t = TntTrace(o)
            known_userids.add(o.userid)
            traces[o.userid] = t
            process_hops_pings(t, t.real_hops, pings, queue, vp=t.vp, probed=probed)
            if t.can_identify():
                t.identify(queue, tracetests, pings)
                finish_trace(t, traces)
        else:
            userids = tracetests.add_trace(o, vp)
            # if len(userids) > 0:
            logger.debug(f"Found userids {userids} waiting for ({o.dst}, {vp})")
            for userid in userids:
                trace = traces.get(userid)
                if trace is not None:
                    trace.process_trace(o, pings, queue)
                    if trace.waiting == 0:
                        trace.check_uturn()
                        trace.collect_visible_tunnels()
                        write_annotated(trace)
                        # print(str(trace))
                        logger.debug(f"DELETING userid {userid}")
                        del traces[userid]  # free immediately
                else:
                    logger.debug(
                        f"No trace found for userid: {userid} for dst {o.dst}. This should not happen"
                    )

    else:
        npings += 1
        pings.process(o)
        rttl = pings.get_rttl(o.dst)
        for hop, trace in pings.blocked(o.dst):
            hop.process_ping(rttl, queue, trace, tracetests, pings)
            finish_trace(trace, traces)
    process_queue(queue, ctrl, instmap)
    return ntraces, npings


def main() -> int:
    pings = PingTests()
    tracetests = TraceTests()
    known_userids.clear()

    parser = argparse.ArgumentParser()
    group1 = parser.add_mutually_exclusive_group(required=True)
    group1.add_argument("-f", "--file", help="Warts file to read")
    group1.add_argument("-m", "--mux", help="Scamper Mux to use")
    group1.add_argument("-d", "--dump", help="Dump JSON output from old TNT to text")
    parser.add_argument("-i", "--ip", help="IP address to trace")
    parser.add_argument("-a", "--addresses", help="File of IP addresses to probe")
    parser.add_argument(
        "-s",
        "--seed",
        help="File with list of initial traceroutes to use for measurements",
    )
    parser.add_argument(
        "-l",
        "--log",
        action="store",
        type=str,
        help="",
        nargs="?",
        default=None,
        const="./PyTNT.log",
        dest="logfile",
    )
    parser.add_argument(
        "-v",
        "--vps",
        help="File with vp names on each line. Defaults to all available vps",
    )
    parser.add_argument(
        "-o",
        "--outdir",
        type=str,
        help="The directory to write output files to",
        default=".",
    )
    parser.add_argument(
        "-p", "--pings", default="", help="A list of files containing pings to use"
    )
    parser.add_argument(
        "-t",
        "--traces",
        default="",
        help="A list of files containing traceroutes to use",
    )
    parser.add_argument(
        "-r",
        "--timeout",
        default=60,
        type=int,
        help="The timeout to use for issuing scamper measurements",
    )
    parser.add_argument("-n", "--annotated", action="store_true")
    args = parser.parse_args()

    global outdir
    outdir = Path(args.outdir)
    global annotated
    annotated = args.annotated
    global logger

    if args.logfile:
        logfilename: LiteralString = outdir / args.logfile
        logging.basicConfig(
            filename=logfilename,
            filemode="a",
            level=logging.DEBUG,
            format="%(asctime)s %(levelname)-8s %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        logger = logging.getLogger("PyTNT")
    else:
        logging.basicConfig(
            level=logging.WARNING,
            format="%(asctime)s %(levelname)-8s %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        logger = logging.getLogger("PyTNT")

    logger.debug("Starting TNT")

    vps_to_use = None
    if args.vps is not None:
        with open(args.vps, "r") as f:
            vps_to_use = [line.strip() for line in f if line.strip() != ""]

    inf: ScamperFile | None = None
    mux: str = ""

    try:
        if args.mux is not None:
            statinfo = os.stat(args.mux)
            if stat.S_ISSOCK(statinfo.st_mode):
                mux = args.mux
            else:
                logger.error(f"Provided MUX ({args.mux}) is not a socket")
                return -1
        elif args.file is not None:
            inf = ScamperFile(args.file, filter_types=[ScamperTrace, ScamperPing])
            # inf.filter_types([ScamperTrace, ScamperPing])
        elif args.dump is not None:
            with open(args.dump, "r") as dumpfile:
                for line in dumpfile:
                    o = json.loads(line)
                    if o["type"] == "trace":
                        dump_trace(o)
                return 0
    except RuntimeError as e:
        logger.error(f"Caught exception while checking args: {e}")
        return -1

    if inf is not None:
        # Replay a previous run: load the seed traces (if any) exactly as the
        # live path does, then feed the recorded measurements through the live
        # handler. Probe requests are discarded, as the results are already in
        # the file.
        probed: set[ScamperAddr] = set()
        replay_traces: dict[int, TntTrace] = {}
        replay_queue: deque[Test] = deque()
        seed_files: list[str] = []
        if args.seed:
            with open(args.seed, "r") as f:
                seed_files = [line.strip() for line in f if line.strip() != ""]
        seed_count = 0
        for o in seed_traces(seed_files):
            t = TntTrace(o, userid=seed_count)
            replay_traces[seed_count] = t
            known_userids.add(seed_count)
            seed_count += 1
            process_hops_pings(
                t, t.real_hops, pings, replay_queue, vp=t.vp, probed=probed
            )
            if t.can_identify():
                t.identify(queue=replay_queue, tracetests=tracetests, pings=pings)
            replay_queue.clear()
        logger.debug(f"Loaded {seed_count} seed traces")
        for o in inf:
            if isinstance(o, ScamperTrace | ScamperPing):
                _handle_result(
                    o,
                    replay_traces,
                    pings,
                    replay_queue,
                    None,
                    {},
                    probed,
                    tracetests,
                )
                replay_queue.clear()
        inf.close()
        logger.debug("Checking leftover traces for uturn")
        for trace in replay_traces.values():
            trace.check_uturn()
            trace.collect_visible_tunnels()
            write_annotated(trace)
        close_annotated()
        for tunnel in tunnels.values():
            print(tunnel)
        print_visible_tunnels()
        return 0

    if len(args.pings) > 0:
        n_init_pings = 0
        logger.debug("Loading provided pings")
        with open(args.pings, "r") as f:
            for line in f:
                # TODO verify files exist
                with ScamperFile(
                    line.strip(), "r", filter_types=[ScamperPing]
                ) as ping_inf:
                    for p in ping_inf:
                        if isinstance(p, ScamperPing):
                            pings.process(p)
                            n_init_pings += 1
        logger.debug(f"Loaded {n_init_pings} initial pings")

    vps: dict[ScamperInst, deque[Test]] = {}
    ctr = 0
    ct = datetime.datetime.now(tz=datetime.UTC).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    outname = outdir / f"tnt.{ct.year:04}{ct.month:02}{ct.day:02}.{ctr}.warts.gz"

    while os.path.exists(outname):
        ctr += 1
        outname = outdir / f"tnt.{ct.year:04}{ct.month:02}{ct.day:02}.{ctr}.warts.gz"

    logger.debug(f"Measurements are being written to {outname}")
    traces: dict[int, TntTrace] = {}
    instmap: dict[str, ScamperInst] = {}
    global tracecount
    tracecount = 0
    global pingcount
    pingcount = 0
    probed = set()
    with (
        ScamperFile(str(outname), "w") as outfile,
        ScamperCtrl(mux=mux, morecb=_feedme, param=vps, outfile=outfile) as ctrl,
    ):
        # Set up scamper ctrl
        vplist = []
        if vps_to_use is None:
            vplist = ctrl.vps()
        else:
            vplist = [
                vp
                for vp in ctrl.vps()
                if (vp.shortname in vps_to_use or vp.name in vps_to_use)
            ]
        logger.debug(f"Using {len(vplist)} vps")
        ctrl.add_vps(vplist)

        for inst in ctrl.instances():
            if inst.shortname == None:
                continue
            instmap[inst.shortname] = inst
            vps[inst] = deque()

        queue: deque[Test] = deque()
        # Load initial traces
        if args.seed:
            t1 = time.perf_counter()
            filelist = []
            with open(args.seed, "r") as f:
                filelist = [line.strip() for line in f if line.strip() != ""]
            ctr = 0
            logger.debug(f"Loading traces from {len(filelist)} files")
            for o in seed_traces(filelist):
                # for fname in filelist:
                userid = tracecount
                tracecount += 1
                t = TntTrace(o, userid=userid)
                traces[userid] = t
                known_userids.add(userid)
                process_hops_pings(t, t.real_hops, pings, queue, vp=t.vp, probed=probed)
                if t.can_identify():
                    t.identify(queue, tracetests, pings)
                process_queue(queue, ctrl, instmap)

            t2 = time.perf_counter()
            logger.debug(f"Loaded files in {t2 - t1} seconds")
            logger.debug(f"Loaded {tracecount} traces!")
            ctr = 0

        # Conduct iniital pings
        elif args.addresses or args.ip:
            ctr = 0
            target_addrs = []
            shortnames = [inst.shortname for inst in ctrl.instances()]
            if args.ip:
                target_addrs = [ScamperAddr(args.ip)]
            elif args.addresses:
                with open(args.addresses, "r") as f:
                    target_addrs = [
                        ScamperAddr(line.strip()) for line in f if line.strip() != ""
                    ]
            for ta in target_addrs:
                if ta.is_reserved() or ta.is_rfc1918():
                    continue
                test = Test(
                    method="trace", dst=ta, vp=shortnames[ctr % len(shortnames)]
                )
                test.userid = ctr
                ctr += 1
                if test.vp not in instmap:
                    continue
                inst = instmap[test.vp]
                if inst not in vps:
                    continue
                vps[inst].append(test)
                # queue.append(test)
            # traces = [None] * ctr
        else:
            logger.error("No valid inputs given, exiting")
            return -1
        # nbase = len([trace for trace in traces if trace is not None])
        while not ctrl.is_done():
            o = ctrl.poll(timeout=datetime.timedelta(seconds=args.timeout))

            if o is None:
                if ctrl.is_done():
                    logger.debug("Done issuing measurements")
                else:
                    logger.debug("Timed out")
                break

            if isinstance(o, ScamperPing | ScamperTrace):
                ntraces, npings = _handle_result(
                    o, traces, pings, queue, ctrl, instmap, probed, tracetests
                )
                tracecount += ntraces
                pingcount += npings

    logger.debug(f"Received {tracecount} traces and {pingcount} pings")

    logger.debug("Checking leftover traces for uturn")

    for trace in traces.values():
        # if trace is None:
        #     continue
        trace.check_uturn()
        trace.collect_visible_tunnels()
        # print(str(trace))
        # del traces[trace.userid]
    for trace in traces.values():
        write_annotated(trace)
    close_annotated()

    for tunnel in tunnels.values():
        print(tunnel)
    print_visible_tunnels()
    logger.info("Done")

    return 0


if __name__ == "__main__":
    main()
