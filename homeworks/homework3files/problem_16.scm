(herald "Problem 16")

;; Goals version of Problem 7 (Yahalom).
;; A and S share kas; B and S share kbs; S generates kab.
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : TODO 1: receive the two components: {b, kab, na, nb}_kas and the ticket {a, kab}_kbs
;;   ___2___ : TODO 2: receive the ticket for B and the proof protected by kab
;;   ___3___ : TODO 3: send A the record with b, kab, na, nb, and also B its ticket
;;   ___4___ : conclusion: a server strand z-0 of height 2 made the ticket: same a, kab, kbs; z-0 node 1 precedes z node 2
;;   ___5___ : assumptions: kab is fresh (TODO 4); kas and kbs are safe

(defprotocol yahalom basic
  (defrole initiator
    (vars (a b s name) (na nb text) (kas kbs kab skey))
    (trace
      (send (cat a na))
      ___1___
      (send (cat (enc a kab kbs) (enc nb kab)))))
  (defrole responder
    (vars (a b s name) (na nb text) (kas kbs kab skey))
    (trace
      (recv (cat a na))
      (send (cat b (enc a na nb kbs)))
      ___2___))
  (defrole server
    (vars (a b s name) (na nb text) (kas kbs kab skey))
    (trace
      (recv (cat b (enc a na nb kbs)))
      ___3___)))

;;; GOAL A: A's point of view.
(defgoal yahalom
  (forall ((a b s name) (na nb text) (kas kbs kab skey) (z strd))
    (implies
      (and (p "initiator" z 3)
           (p "initiator" "b" z b)
           (p "initiator" "na" z na)
           (p "initiator" "nb" z nb)
           (p "initiator" "kas" z kas)
           (p "initiator" "kab" z kab)
           (uniq na)
           (non kas)
           (non kbs))
      (exists ((z-0 strd))
        (and (p "server" z-0 2)
             (p "server" "b" z-0 b)
             (p "server" "na" z-0 na)
             (p "server" "nb" z-0 nb)
             (p "server" "kas" z-0 kas)
             (p "server" "kab" z-0 kab)
             (prec z 0 z-0 0)
             (prec z-0 1 z 1))))))

;;; GOAL B: B's point of view.
(defgoal yahalom
  (forall ((a b s name) (na nb text) (kbs kab skey) (z strd))
    (implies
      (and (p "responder" z 3)
           (p "responder" "a" z a)
           (p "responder" "nb" z nb)
           (p "responder" "kbs" z kbs)
           (p "responder" "kab" z kab)
           (uniq nb)
           (non kbs))
      ___4___)))

;;; GOAL C: S's point of view.
(defgoal yahalom
  (forall ((a b s name) (na nb text) (kas kbs kab skey) (z strd))
    (implies
      (and (p "server" z 2)
           (p "server" "a" z a)
           (p "server" "na" z na)
           (p "server" "nb" z nb)
           (p "server" "kbs" z kbs)
           ___5___)
      (exists ((z-0 strd))
        (and (p "responder" z-0 2)
             (p "responder" "a" z-0 a)
             (p "responder" "na" z-0 na)
             (p "responder" "nb" z-0 nb)
             (p "responder" "kbs" z-0 kbs)
             (prec z-0 1 z 0))))))

;;; QUESTIONS:
;;; 1. In Goal B, try adding (p "server" "nb" z-0 nb) to the conclusion.
;;;    Is it still satisfied? Which message links the ticket to nb?
;;; 2. Which two roles' messages could in principle contain the same ciphertext
;;;    shape as {a, na, nb}_kbs? Why can't Goal C's conclusion be confused?
