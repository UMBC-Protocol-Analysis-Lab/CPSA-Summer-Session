(herald "Problem 12")

;; Goals version of Problem 3 (Needham-Schroeder public key) and its challenge.
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : assumptions: both private keys are safe, and n1 is fresh
;;   ___2___ : conclusion: a resp strand z-0 of height 2 with matching a, b, n1, n2 exists; z node 0 precedes z-0 node 0; z-0 node 1 precedes z node 1
;;   ___3___ : premise: resp strand z of height 3 with params a, b, n1, n2
;;   ___4___ : premise: a listener strand w that hears n2

(defprotocol prob_three basic
  (defrole init
    (vars (a b name) (n1 n2 text))
    (trace
      (send (enc n1 a (pubk b)))
      (recv (enc n1 n2 (pubk a)))
      (send (enc n2 (pubk b)))))
  (defrole resp
    (vars (b a name) (n2 n1 text))
    (trace
      (recv (enc n1 a (pubk b)))
      (send (enc n1 n2 (pubk a)))
      (recv (enc n2 (pubk b)))))
  (comment "Needham-Schroeder"))

;;; GOAL A: initiator authenticates the responder.
(defgoal prob_three
  (forall ((a b name) (n1 n2 text) (z strd))
    (implies
      (and (p "init" z 3)
           (p "init" "a" z a)
           (p "init" "b" z b)
           (p "init" "n1" z n1)
           (p "init" "n2" z n2)
           ___1___)
      ___2___)))

;;; GOAL B (challenge, from problem_3_challenge): responder authenticates the
;;; initiator. Fill in the premise lines that describe the responder strand.
(defgoal prob_three
  (forall ((a b name) (n1 n2 text) (z strd))
    (implies
      (and ___3___
           (non (privk a))
           (non (privk b))
           (uniq n2))
      (exists ((z-0 strd))
        (and (p "init" z-0 3)
             (p "init" "a" z-0 a)
             (p "init" "b" z-0 b)
             (p "init" "n1" z-0 n1)
             (p "init" "n2" z-0 n2)
             (prec z-0 0 z 0)
             (prec z 1 z-0 1)
             (prec z-0 2 z 2))))))

;;; GOAL C: secrecy of n2 from the responder's point of view.
(defgoal prob_three
  (forall ((a b name) (n1 n2 text) (z w strd))
    (implies
      (and (p "resp" z 3)
           (p "resp" "a" z a)
           (p "resp" "b" z b)
           (p "resp" "n2" z n2)
           (non (privk a))
           (non (privk b))
           (uniq n2)
           ___4___)
      (false))))

;;; QUESTIONS:
;;; 1. Goal B and Goal C: run CPSA and read the shapes. In the shape, whom is
;;;    the initiator talking to?  (This is Lowe's attack.)
;;; 2. Why is Goal A still satisfied even though Goal B is not?
