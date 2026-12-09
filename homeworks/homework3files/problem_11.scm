(herald "Problem 11")

;; Goals version of Problem 2 and its challenge.
;; Note that party1 sends its own private key inside message 1.
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : assumption: the partner's private key is safe
;;   ___2___ : premise: a listener strand w that hears n1
;;   ___3___ : conclusion: this situation is impossible
;;   ___4___ : premise: party2 strand z of height 3 with params p1, p2, n2; n2 is fresh; listener w hears n2

(defprotocol prob_two basic
  (defrole party1 (vars (p1 p2 name) (n1 n2 text))
    (trace
      (send (enc (privk p1) p2 n1 (pubk p2)))
      (recv (enc p1 p2 n2 (pubk p1)))
      (send (enc "hello" p2 n2 (pubk p2)))))
  (defrole party2 (vars (p1 p2 name) (n1 n2 text))
    (trace
      (recv (enc (privk p1) p2 n1 (pubk p2)))
      (send (enc p1 p2 n2 (pubk p1)))
      (recv (enc "hello" p2 n2 (pubk p2))))))

;;; GOAL A: secrecy of n1 from party1's point of view.
(defgoal prob_two
  (forall ((p1 p2 name) (n1 text) (z w strd))
    (implies
      (and (p "party1" z 3)
           (p "party1" "p1" z p1)
           (p "party1" "p2" z p2)
           (p "party1" "n1" z n1)
           (uniq n1)
           ___1___
           ___2___)
      ___3___)))

;;; GOAL B (challenge, from problem_2_challenge): secrecy of n2 from party2's
;;; point of view. Fill in the premise, using (uniq n2) as in the original
;;; skeleton, and NO assumption about any private key.
(defgoal prob_two
  (forall ((p1 p2 name) (n2 text) (z w strd))
    (implies
      ___4___
      (false))))

;;; QUESTIONS:
;;; 1. Goal B: examine the shape CPSA prints. Which strand makes n2 learnable,
;;;    and what does the adversary obtain from that strand?
;;; 2. Which single assumption would you add to Goal A's premise to make the
;;;    private key (privk p1) a secret? Is that assumption even consistent with
;;;    the existence of the party1 strand? Explain.
