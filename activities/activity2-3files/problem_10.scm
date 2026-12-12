(herald "Problem 10")

;; Goals version of Problem 1 (CPSA 4 defgoal syntax).
;; Each goal reads: forall strands/values, (premises => conclusion).
;;   (strand role z h (v t) ...)   z is a strand of that role with at least h nodes;
;;                                  each (v t) says role variable v of z equals t.
;;                                  Role names are NOT quoted. z is a strand variable.
;;   (listener w t)         w is a listener strand: the adversary learns t
;;   (prec z i w j)         node i of z precedes node j of w
;;   (non t) / (uniq t) / (ugen t)   t never originates / originates once / is generated once
;;   (false)                no such situation is possible
;;   (exists ((v sort)) (and ...))   conclusion with new strands
;; (This is the abbreviated syntax from Section 7.5 of the CPSA 4 manual; it means
;;  the same as the longer (p ...) predicates.)
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : assumption: the key that decrypts message 1 is never originated
;;   ___2___ : assumption: n1 is freshly chosen
;;   ___3___ : premise: a listener strand w that hears n1
;;   ___4___ : conclusion: some party2 strand z-0 (height 2) with the same p1, p2, n1 exists, z node 0 precedes z-0 node 0, and z-0 node 1 precedes z node 1
;;   ___5___ : assumptions: both long-term private keys are safe, and n2 is fresh

(defprotocol prob_one basic
  (defrole party1 (vars (p1 p2 name) (n1 n2 text))
    (trace
      (send (enc p1 p2 n1 (pubk p2)))
      (recv (enc p1 p2 n2 (pubk p1)))
      (send (enc "hello" p2 n2 (pubk p2)))))
  (defrole party2 (vars (p1 p2 name) (n1 n2 text))
    (trace
      (recv (enc p1 p2 n1 (pubk p2)))
      (send (enc p1 p2 n2 (pubk p1)))
      (recv (enc "hello" p2 n2 (pubk p2))))))

;;; GOAL A: secrecy of n1 from party1's point of view.
(defgoal prob_one
  (forall ((p1 p2 name) (n1 text) (z w strd))
    (implies
      (and (strand party1 z 3 (p1 p1) (p2 p2) (n1 n1))
           ___1___
           ___2___
           ___3___)
      (false))))

;;; GOAL B: does party1 authenticate party2?
(defgoal prob_one
  (forall ((p1 p2 name) (n1 text) (z strd))
    (implies
      (and (strand party1 z 3 (p1 p1) (p2 p2) (n1 n1))
           (non (privk p1))
           (non (privk p2)))
      ___4___)))

;;; GOAL C: secrecy of n2 from party2's point of view.
;;; (The original skeleton assumed only (non-orig (privk p1)) and (uniq-orig n2).)
(defgoal prob_one
  (forall ((p1 p2 name) (n2 text) (z w strd))
    (implies
      (and (strand party2 z 2 (p1 p1) (p2 p2) (n2 n2))
           ___5___
           (listener w n2))
      (false))))

;;; QUESTIONS (answer after running CPSA):
;;; 1. Is Goal B satisfied? Look at message 2. Who can build it?
;;; 2. In Goal C, why is (non (privk p2)) needed? Which role would re-encrypt n2?
