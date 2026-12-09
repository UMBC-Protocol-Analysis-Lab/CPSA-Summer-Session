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
      (and (p "initiator" z 2)
           (p "initiator" "a" z a)
           (p "initiator" "b" z b)
           (p "initiator" "m" z m)
           (p "initiator" "na" z na)
           (p "initiator" "kas" z kas)
           (p "initiator" "kab" z kab)
           (uniq m)
           (uniq na)
           (non kas))
      ___4___)))

;;; GOAL B: responder point of view.
(defgoal otway_rees
  (forall ((a b s name) (m nb text) (kbs kab skey) (z strd))
    (implies
      (and (p "responder" z 4)
           (p "responder" "a" z a)
           (p "responder" "b" z b)
           (p "responder" "m" z m)
           (p "responder" "nb" z nb)
           (p "responder" "kbs" z kbs)
           (p "responder" "kab" z kab)
           (uniq nb)
           (non kbs))
      (exists ((z-0 strd))
        (and (p "server" z-0 2)
             (p "server" "a" z-0 a)
             (p "server" "b" z-0 b)
             (p "server" "m" z-0 m)
             (p "server" "nb" z-0 nb)
             (p "server" "kbs" z-0 kbs)
             (p "server" "kab" z-0 kab)
             (prec z 1 z-0 0)
             (prec z-0 1 z 2))))))

;;; GOAL C: server point of view; secrecy of the session key.
(defgoal otway_rees
  (forall ((a b s name) (m na nb text) (kas kbs kab skey) (z w strd))
    (implies
      (and (p "server" z 2)
           (p "server" "kab" z kab)
           ___5___
           (p "" w 2)
           (p "" "x" w kab))
      (false))))

;;; QUESTIONS:
;;; 1. In Goal B, why can the server's a, b, and m be required to match the
;;;    responder's, even though B cannot read the ciphertext under kas?
;;; 2. Which role actually creates the encryption {nb, kab}_kbs?
