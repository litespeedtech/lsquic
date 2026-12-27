##############################
LSQUIC BBRv3 draft deviations
##############################

LSQUIC's BBRv3 controller targets
``draft-ietf-ccwg-bbr-06``.  This page records deliberate differences from
that draft and transport-integration limitations.  It does not repeat
implementation corrections that now follow the draft.  The checked-in draft
text and its hash are ``draft-ietf-ccwg-bbr-06.txt`` and
``draft-ietf-ccwg-bbr-06.sha256``.

Startup loss exit
=================

The draft permits Startup to exit on sustained high loss.  LSQUIC exits
Startup only after the bandwidth-growth plateau test.  This avoids treating
random non-congestion loss as a capacity signal, including in the regular
profile.  CE feedback is separate: a validated CE event can move Startup to
Drain.

ProbeBW loss provenance
=======================

The draft's probe-loss logic includes data sent in ProbeBW_REFILL.  LSQUIC
attributes a probe-loss verdict only to packets sent in ProbeBW_UP.  On paths
near ``LossThresh``, a REFILL loss can otherwise end UP before any UP packet
is acknowledged and prevent the probe from measuring capacity.  The UP packet
number range is therefore tracked explicitly; losses outside that range do not
set the probe's inflight cap.

This is a measured random-loss tradeoff, not a claim that REFILL loss is
non-congesting.  Ordinary loss accounting and the controller's short-term
bounds still receive those losses.

In ``InflightAtLoss`` ([draft-ietf-ccwg-bbr-06], Section 5.5.10.2), LSQUIC
clamps ``lost_prefix`` to zero when earlier losses already consumed the loss
budget.  The draft allows a negative prefix.  LSQUIC therefore returns at
least the flight preceding the lost packet, ``tx_in_flight - packet_size``,
which can leave a higher long-term inflight cap than the draft.  This case
can arise when losses of older packets, including REFILL packets excluded
from the UP verdict, are declared after the UP packet was sent.

ACK aggregation and ProbeBW_UP
==============================

LSQUIC retains a temporary ACK-aggregation allowance while in ProbeBW_UP.
It may add at most one send quantum to a finite ``inflight_longterm`` cap, so
a probe can replace an ACK burst after prior loss established that cap.  ACKs
for packets sent under this allowance cannot raise the persistent cap.
More generally, LSQUIC omits the safe-loss ACK step of ``AdaptLongTermModel``
([draft-ietf-ccwg-bbr-06], Section 5.3.3.9) in every state: it never raises
``inflight_longterm`` directly to ``RS.tx_in_flight``.  This also prevents
samples sent before a loss cut from immediately raising the cap again.
Persistent upward adaptation instead uses the draft's dedicated UP probing.

LSQUIC also keeps its established ACK-processing order: the current ACK's
aggregation update can affect its cwnd calculation, while bandwidth-growth
and probe decisions use the preceding aggregation state.  Changing that order
would alter established ProbeBW exits and requires separate measurements.

Within ProbeBW_UP, LSQUIC also checks whether to leave UP before attempting
``ProbeInflightLongtermUpward`` growth.  The draft orders the upward-growth
step first.  This retained ordering changes an UP exit at the boundary and is
kept with the ACK-processing policy above.

Initial model and Drain bounds
==============================

When bandwidth is zero or the minimum RTT is unknown,
``InflightFromBW`` uses ``InitialCwnd * gain`` as its raw inflight estimate.
The draft's ``BDPMultiple`` ([draft-ietf-ccwg-bbr-06], Section 5.6.4.2)
instead returns an unscaled ``InitialCwnd`` for an unknown minimum RTT, and
zero for zero bandwidth with a known minimum RTT.  With Startup's cwnd gain
of two, LSQUIC's fallback doubles the initial model cap.  Startup still
permits window growth while total delivered data is below ``InitialCwnd``.

LSQUIC also applies a finite ``inflight_longterm`` cap in Drain, as well as
in the draft's ProbeBW and ProbeRTT states.  The draft's
``BoundCwndForModel`` ([draft-ietf-ccwg-bbr-06], Section 5.6.4.7) does not
apply that long-term cap in Drain.  The difference matters when Startup
enters Drain with a finite cap, for example after validated CE feedback.

Loss profiles
=============

``LSQUIC_BBR3_LOSS_MEDIUM`` and ``LSQUIC_BBR3_LOSS_HIGH`` are LSQUIC tuning
profiles, not draft BBRv3 modes.  Both use a 30 percent loss threshold and a
100 ms ProbeRTT duration, instead of the regular profile's 2 percent and
200 ms.  The high-loss profile also requires six bandwidth-growth plateaus,
rather than three, before Startup or ProbeBW_UP treats bandwidth as full.

For these profiles, short-term bandwidth and inflight bounds are normally
adapted only when the round crosses the configured loss threshold.  A lossy
round with substantially elevated smoothed RTT can still reduce the inflight
bound.  See :member:`lsquic_engine_settings.es_bbr3_loss_mode` for the public
configuration and operational consequences.

ECN and loss integration
========================

Validated QUIC ECN-CE feedback has a controller-specific recovery bound:
LSQUIC applies a 30 percent bandwidth and inflight reduction at most once per
recovery flight.  New CE reports extend the recovery boundary.  Fresh
delivery with validated feedback and no new CE releases only the ECN bounds;
packet-loss bounds remain independent.  If ECN is disabled, fresh delivery
also releases outstanding ECN recovery.

This policy is independent of the loss profile.  A tail-loss-probe expiration
retains generic retransmission accounting without reporting congestion loss.
If loss is subsequently confirmed, BBRv3 and the sampler count the lost bytes.
Confirmation does not trigger a generic loss event; BBRv1 and BBR-Copilot also
ignore the per-packet loss notification for these records.  This preserves
legacy recovery behavior for a tail repaired by a probe.  These are QUIC
transport integration choices around the draft controller model.

Packet number spaces: known limitation
======================================

BBRv3 currently keeps one last-sent packet number and compares packet numbers
for round ends, ECN recovery boundaries, and UP loss provenance without
distinguishing IETF QUIC's Initial, Handshake, and Application Data spaces.
Numbers in different spaces are not comparable.  During the handshake this
can end a round at the wrong boundary or misplace ECN recovery and probe
boundaries.  Samples are normally application-limited then, limiting the
expected effect to early connection behavior.  Transport ECN validation
still operates separately for each packet number space.  gQUIC has a single
packet number space and is unaffected by this limitation.

Unavailable draft behavior
==========================

On RTO, LSQUIC cuts cwnd to ``MinPipeCwnd`` (four SMSS), instead of the
draft's current inflight plus one SMSS ([draft-ietf-ccwg-bbr-06], Section
5.6.4.4).  The timeout callback does not receive the in-flight byte count.
Thus the cut can be either larger or smaller than the draft's window,
depending on how much data remains in flight.

The draft restores a timeout-reduced cwnd on recovery exit.  LSQUIC's
congestion-controller interface has no reliable timeout-recovery exit
notification.  Outside ProbeRTT, BBRv3 instead restores the saved cwnd on the
first ACK that newly acknowledges data; duplicate ACKs retain the
conservative RTO window.  ProbeRTT only caps the window and does not grow it
on delivery ACKs.  An RTO during ProbeRTT therefore keeps cwnd at the minimum
pipe until ProbeRTT ends; the pending restore is consumed by a delivery ACK
outside ProbeRTT.  ProbeRTT exit independently restores its saved window.

The draft's spurious-loss undo cannot be implemented with the current LSQUIC
congestion-controller interface: loss recovery does not notify a controller
when a previously declared loss is later found to be spurious.  LSQUIC keeps
no inactive undo state, so a spurious loss can constrain the model until later
probing recovers it.

The draft's phase-specific ACK_FREQUENCY guidance is also not applied.
LSQUIC leaves the existing ACK_FREQUENCY policy unchanged because no paired
measurements have established a safe phase-specific policy.
