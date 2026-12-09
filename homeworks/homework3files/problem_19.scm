(herald "Problem 19")

;; Capstone: Needham-Schroeder-Lowe, the fixed version of Problem 12.
;;   1. A -> B : {Na, A}_pkB
;;   2. B -> A : {Na, Nb, B}_pkA     <- Lowe's fix: B's name is added
;;   3. A -> B : {Nb}_pkB
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : the resp role with Lowe's fix
;;   ___2___ : conclusion: an init strand z-0 of height 3 with the same a, b, n1, n2; z-0 node 0 precedes z node 0, z node 1 precedes z-0 node 1, z-0 node 2 precedes z node 2
;;   ___3___ : premise: a listener strand w that hears n2

(defprotocol nsl basic
  (defrole init
    (vars (a b name) (n1 n2 text))
    (trace
      (send (enc n1 a (pubk b)))
      (recv (enc n1 n2 b (pubk a)))
      (send (enc n2 (pubk b)))))
  ___1___
  (comment "Needham-Schroeder-Lowe"))

;;; GOAL A: initiator authenticates the responder (same as Problem 12, Goal A).
(defgoal nsl
  (forall ((a b name) (n1 n2 text) (z strd))
    (implies
      (and (p "init" z 3)
           (p "init" "a" z a)
           (p "init" "b" z b)
           (p "init" "n1" z n1)
           (p "init" "n2" z n2)
           (non (privk a))
           (non (privk b))
           (uniq n1))
      (exists ((z-0 strd))
        (and (p "resp" z-0 2)
             (p "resp" "a" z-0 a)
             (p "resp" "b" z-0 b)
             (p "resp" "n1" z-0 n1)
             (p "resp" "n2" z-0 n2)
             (prec z 0 z-0 0)
             (prec z-0 1 z 1))))))

;;; GOAL B: responder authenticates the initiator (the goal that failed in
;;; Problem 12).
(defgoal nsl
  (forall ((a b name) (n1 n2 text) (z strd))
    (implies
      (and (p "resp" z 3)
           (p "resp" "a" z a)
           (p "resp" "b" z b)
           (p "resp" "n1" z n1)
           (p "resp" "n2" z n2)
           (non (privk a))
           (non (privk b))
           (uniq n2))
      ___2___)))

;;; GOAL C: secrecy of n2 (compare Problem 12, Goal C).
(defgoal nsl
  (forall ((a b name) (n1 n2 text) (z w strd))
    (implies
      (and (p "resp" z 3)
           (p "resp" "a" z a)
           (p "resp" "b" z b)
           (p "resp" "n2" z n2)
           (non (privk a))
           (non (privk b))
           (uniq n2)
           ___3___)
      (false))))

;;; QUESTIONS:
;;; 1. Compare the shapes for Problem 12 Goal B and this Goal B. What stops
;;;    the adversary from relaying the first message to a different responder?
;;; 2. Which single field, in which message, makes the difference?
