(herald "Problem 14")

;; Goals version of Problem 5.
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : premise: init strand z with at least 3 nodes whose b and m are b and m
;;   ___2___ : premise: a listener strand w that hears m
;;   ___3___ : conclusion: a resp strand z-0 of height 2 sent that very pair n1, n2, and z-0 node 1 precedes z node 1

(defprotocol prob5 basic
  (defrole init (vars (a b name) (n1 n2 m x y text))
    (trace
      (send a)
      (recv (cat b n1 n2))
      (send (cat a (enc n1 n2 m (pubk b))))
      (recv (cat n1 x (enc x y n1 (pubk b))))))
  (defrole resp (vars (b a name) (n1 n2 x y text))
    (trace
      (recv a)
      (send (cat b n1 n2))
      (recv (cat a (enc n1 x y (pubk b))))
      (send (cat n1 x (enc x y n1 (pubk b)))))
    (uniq-orig n1 n2)))

;;; GOAL A: does the initiator's secret m stay secret?
;;; (The original skeleton: an init strand, a listener for m, (uniq-orig m)
;;; and (non-orig (privk b)).)
(defgoal prob5
  (forall ((b name) (m text) (z w strd))
    (implies
      (and ___1___
           (uniq m)
           (non (privk b))
           ___2___)
      (false))))

;;; GOAL B: does the initiator know anything about n1 and n2?
;;; (They come from the first reply, which the adversary can supply.)
(defgoal prob5
  (forall ((a b name) (n1 n2 text) (z strd))
    (implies
      (and (p "init" z 2)
           (p "init" "a" z a)
           (p "init" "b" z b)
           (p "init" "n1" z n1)
           (p "init" "n2" z n2)
           (non (privk b)))
      ___3___)))

;;; QUESTIONS:
;;; 1. Goal A: read the shape CPSA prints. How many resp strands does it use?
;;;    What does the resp role do with a ciphertext that is not "its own"?
;;; 2. Goal B: what does the answer tell you about the init role's view of
;;;    n1 and n2?
