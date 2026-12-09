(herald "Problem 13")

;; Goals version of Problem 4.
;; The first message is signed with (privk b); the reply is signed with (privk a).
;; Message 3 sends S in the clear.
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : the resp role: receive the request, send the signed reply, receive S/salt/n2/a/b, send hello under S
;;   ___2___ : conclusion: a resp strand z-0 of height 2 with the same a, b, n1 exists; z node 0 precedes z-0 node 0; z-0 node 1 precedes z node 1
;;   ___3___ : assumption: S was freshly generated

(defprotocol prob_four basic
  (defrole init (vars (a b name) (n1 n2 salt text) (S skey))
    (trace
      (send (enc "salt?" n1 a b (privk b)))
      (recv (enc salt n1 n2 a b (privk a)))
      (send (cat S salt n2 a b))
      (recv (enc "hello" S))))
  ___1___)

;;; GOAL A: the initiator's view of the signed reply.
(defgoal prob_four
  (forall ((a b name) (n1 n2 salt text) (S skey) (z strd))
    (implies
      (and (p "init" z 4)
           (p "init" "a" z a)
           (p "init" "b" z b)
           (p "init" "n1" z n1)
           (p "init" "S" z S)
           (non (privk a))
           (uniq n1)
           (ugen S))
      ___2___)))

;;; GOAL B: the responder's view of message 3 (this is the skeleton in the
;;; original, with (uniq-gen S)).
(defgoal prob_four
  (forall ((a b name) (n1 n2 salt text) (S skey) (z strd))
    (implies
      (and (p "resp" z 3)
           (p "resp" "a" z a)
           (p "resp" "b" z b)
           (p "resp" "n1" z n1)
           (p "resp" "n2" z n2)
           (p "resp" "S" z S)
           (non (privk a))
           (non (privk b))
           (uniq n2)
           ___3___)
      (exists ((z-0 strd))
        (and (p "init" z-0 3)
             (p "init" "a" z-0 a)
             (p "init" "b" z-0 b)
             (p "init" "n1" z-0 n1)
             (p "init" "n2" z-0 n2)
             (p "init" "S" z-0 S)
             (prec z 1 z-0 1)
             (prec z-0 2 z 2))))))

;;; QUESTIONS:
;;; 1. Delete the (ugen S) line from Goal B and run CPSA again. Is it still
;;;    satisfied? Why does the signature on message 2 not help the responder?
;;; 2. Write (as a Goal C) a secrecy goal for S from the initiator's point of
;;;    view. Is it satisfied? What in the protocol is responsible?
