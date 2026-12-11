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
      (and (strand initiator z 3 (b b) (na na) (nb nb) (kas kas) (kab kab))
           (uniq na)
           (non kas)
           (non kbs))
      (exists ((z-0 strd))
        (and (strand server z-0 2 (b b) (na na) (nb nb) (kas kas) (kab kab))
             (prec z 0 z-0 0)
             (prec z-0 1 z 1))))))

;;; GOAL B: B's point of view.
(defgoal yahalom
  (forall ((a b s name) (na nb text) (kbs kab skey) (z strd))
    (implies
      (and (strand responder z 3 (a a) (nb nb) (kbs kbs) (kab kab))
           (uniq nb)
           (non kbs))
      ___4___)))

;;; GOAL C: S's point of view.
(defgoal yahalom
  (forall ((a b s name) (na nb text) (kas kbs kab skey) (z strd))
    (implies
      (and (strand server z 2 (a a) (na na) (nb nb) (kbs kbs))
           ___5___)
      (exists ((z-0 strd))
        (and (strand responder z-0 2 (a a) (na na) (nb nb) (kbs kbs))
             (prec z-0 1 z 0))))))

;;; QUESTIONS:
;;; 1. In Goal B, try adding (strand server z-0 2 (nb nb)) to the conclusion.
;;;    Is it still satisfied? Which message links the ticket to nb?
;;; 2. Which two roles' messages could in principle contain the same ciphertext
;;;    shape as {a, na, nb}_kbs? Why can't Goal C's conclusion be confused?
