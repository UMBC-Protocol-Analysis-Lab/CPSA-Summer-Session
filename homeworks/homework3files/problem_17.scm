(herald "Problem 17")

;; Goals version of Problem 8 (Wide-Mouthed Frog).
;; Timestamps are modeled as text.
;; NOTE: the server's forward {ts, a, kab}_kbs has the same shape as A's
;; {ta, b, kab}_kas, so the conclusions below are disjunctions.
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : TODO 1: send A and the encrypted record containing ta, B, kab
;;   ___2___ : TODO 2: forward the record for B: server timestamp, A, session key
;;   ___3___ : TODO 3: receive the server's encrypted record for B
;;   ___4___ : second disjunct: an initiator strand z-0 can also create that ciphertext, with ta=ts, b=a, kas=kbs; z-0 node 0 precedes z node 0
;;   ___5___ : second disjunct: another server strand z-0 forwarded it, with ts=ta, a=b, kbs=kas; z-0 node 1 precedes z node 0

(defprotocol wide_mouthed_frog basic
  (defrole initiator
    (vars (a b s name) (ta text) (kas kab skey))
    (trace
      ___1___))
  (defrole server
    (vars (a b s name) (ta ts text) (kas kbs kab skey))
    (trace
      (recv (cat a (enc ta b kab kas)))
      ___2___))
  (defrole responder
    (vars (a b s name) (ts text) (kbs kab skey))
    (trace
      ___3___)))

;;; GOAL A: B's point of view. Who created {ts, a, kab}_kbs?
(defgoal wide_mouthed_frog
  (forall ((a b s name) (ts text) (kbs kab skey) (z strd))
    (implies
      (and (p "responder" z 1)
           (p "responder" "a" z a)
           (p "responder" "ts" z ts)
           (p "responder" "kbs" z kbs)
           (p "responder" "kab" z kab)
           (non kbs))
      (or (exists ((z-0 strd))
            (and (p "server" z-0 2)
                 (p "server" "ts" z-0 ts)
                 (p "server" "a" z-0 a)
                 (p "server" "kab" z-0 kab)
                 (p "server" "kbs" z-0 kbs)
                 (prec z-0 1 z 0)))
          ___4___))))

;;; GOAL B: S's point of view. Who created {ta, b, kab}_kas?
(defgoal wide_mouthed_frog
  (forall ((a b s name) (ta ts text) (kas kbs kab skey) (z strd))
    (implies
      (and (p "server" z 2)
           (p "server" "b" z b)
           (p "server" "ta" z ta)
           (p "server" "kas" z kas)
           (p "server" "kab" z kab)
           (uniq ts)
           (non kas)
           (non kbs))
      (or (exists ((z-0 strd))
            (and (p "initiator" z-0 1)
                 (p "initiator" "ta" z-0 ta)
                 (p "initiator" "b" z-0 b)
                 (p "initiator" "kas" z-0 kas)
                 (p "initiator" "kab" z-0 kab)
                 (prec z-0 0 z 0)))
          ___5___))))

;;; QUESTIONS:
;;; 1. Replace each (or ...) by only its first disjunct. Is the goal still
;;;    satisfied? What does the failing shape look like?
;;; 2. Why is there no secrecy goal for kab here? (Hint: what is kbs in the
;;;    server role, and who chooses it?)
