These ProVerif (.pv) and Tamarin (.spthy) models of the revised protocol were
written during the revision but could NOT be executed in the revision
environment (neither tool could be installed). They are provided so that the
authors can run them locally:

    proverif faga_c2t_v2.pv
    tamarin-prover --prove faga_c2t_v2.spthy

Do not cite any result from them in the manuscript until they have been run
and the exact outputs saved next to the models. If a model fails to parse,
fix the syntax only; if a query is falsified, inspect the attack trace before
changing the protocol or the paper.

The executed analysis reported in the manuscript is in ../ (Verifpal 1.6.6).
