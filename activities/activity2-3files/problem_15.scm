(herald "Problem 15")

;; Goals version of Problem 6 (Otway-Rees).
;; Long-term keys: kas is shared by A and S; kbs is shared by B and S.
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : TODO 1: receive the server's response: M and the ticket for A
;;   ___2___ : TODO 2: forward both encrypted nonce records, with M, A, B, to the server
;;   ___3___ : TODO 3: reply with M and the two nonce/session-key records
;;   ___4___ : conclusion: a server strand z-0 of height 2 with the same m, na, kas, kab; z node 0 precedes z-0 node 0; z-0 node 1 precedes z node 1
;;   ___5___ : assumptions: kab is fresh; kas and kbs are safe

(defprotocol otway_rees basic
  (defrole initiator
    (vars (a b s name) (m na text) (kas kab skey))
    (trace
      (send (cat m a b (enc na m a b kas)))
      ___1___))
  (defrole responder
    (vars (a b s name) (m na nb text) (kas kbs kab skey))
    (trace
      (recv (cat m a b (enc na m a b kas)))
      ___2___
      (recv (cat m (enc na kab kas) (enc nb kab kbs)))
      (send (cat m (enc na kab kas)))))
  (defrole server
    (vars (a b s name) (m na nb text) (kas kbs kab skey))
    (trace
      (recv (cat m a b (enc na m a b kas) (enc nb m a b kbs)))
      ___3___)))

;;; GOAL A: initiator point of view.
(defgoal otway_rees
  (forall ((a b s name) (m na text) (kas kab skey) (z strd))
    (implies
      (and (strand initiator z 2 (a a) (b b) (m m) (na na) (kas kas) (kab kab))
           (uniq m)
           (uniq na)
           (non kas))
      ___4___)))

;;; GOAL B: responder point of view.
(defgoal otway_rees
  (forall ((a b s name) (m nb text) (kbs kab skey) (z strd))
    (implies
      (and (strand responder z 4 (a a) (b b) (m m) (nb nb) (kbs kbs) (kab kab))
           (uniq nb)
           (non kbs))
      (exists ((z-0 strd))
        (and (strand server z-0 2 (a a) (b b) (m m) (nb nb) (kbs kbs) (kab kab))
             (prec z 1 z-0 0)
             (prec z-0 1 z 2))))))

;;; GOAL C: server point of view; secrecy of the session key.
(defgoal otway_rees
  (forall ((a b s name) (m na nb text) (kas kbs kab skey) (z w strd))
    (implies
      (and (strand server z 2 (kab kab))
           ___5___
           (listener w kab))
      (false))))

;;; QUESTIONS:
;;; 1. In Goal B, why can the server's a, b, and m be required to match the
;;;    responder's, even though B cannot read the ciphertext under kas?
;;; 2. Which role actually creates the encryption {nb, kab}_kbs?
