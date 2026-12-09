(herald "Problem 10")

;; Goals version of Problem 1 (CPSA 4 defgoal syntax).
;; Each goal reads: forall strands/values, (premises => conclusion).
;;   (p "role" z h)        z is a strand of that role with at least h nodes
;;   (p "role" "v" z t)    role variable v of strand z is t
;;   (prec z i w j)        node i of z precedes node j of w
;;   (non t) / (uniq t)    t never originates / originates at most once
;;   (p "" w 2), (p "" "x" w t)   w is a listener: adversary learns t
;;   (false)               no such situation is possible
;;   (exists ((v sort)) (and ...))   conclusion with new strands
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
      (and (p "party1" z 3)
           (p "party1" "p1" z p1)
           (p "party1" "p2" z p2)
           (p "party1" "n1" z n1)
           ___1___
           ___2___
           ___3___)
      (false))))

;;; GOAL B: does party1 authenticate party2?
(defgoal prob_one
  (forall ((p1 p2 name) (n1 text) (z strd))
    (implies
      (and (p "party1" z 3)
           (p "party1" "p1" z p1)
           (p "party1" "p2" z p2)
           (p "party1" "n1" z n1)
           (non (privk p1))
           (non (privk p2)))
      ___4___)))

;;; GOAL C: secrecy of n2 from party2's point of view.
;;; (The original skeleton assumed only (non-orig (privk p1)) and (uniq-orig n2).)
(defgoal prob_one
  (forall ((p1 p2 name) (n2 text) (z w strd))
    (implies
      (and (p "party2" z 2)
           (p "party2" "p1" z p1)
           (p "party2" "p2" z p2)
           (p "party2" "n2" z n2)
           ___5___
           (p "" w 2)
           (p "" "x" w n2))
      (false))))

;;; QUESTIONS (answer after running CPSA):
;;; 1. Is Goal B satisfied? Look at message 2. Who can build it?
;;; 2. In Goal C, why is (non (privk p2)) needed? Which role would re-encrypt n2?
