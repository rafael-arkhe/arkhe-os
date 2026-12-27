----------------------------- MODULE WormGraph -----------------------------
EXTENDS Naturals, Sequences

Events == {1, 2, 3}

VARIABLES ledger, wal

TypeOK ==
    /\ ledger \in Seq(Events)
    /\ wal \in Seq(Events)

Init ==
    /\ ledger = << >>
    /\ wal = << >>

AppendEvent(event) ==
    /\ wal' = Append(wal, event)
    /\ ledger' = Append(ledger, event)

Next ==
    \E e \in Events: AppendEvent(e)

Spec == Init /\ [][Next]_<<ledger, wal>>

InvState04 == Len(ledger) = Len(wal)

StateConstraint == Len(ledger) <= 4
=============================================================================
