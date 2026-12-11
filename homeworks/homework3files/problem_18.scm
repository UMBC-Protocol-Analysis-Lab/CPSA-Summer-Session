(herald "Problem 18")

;; Goals version of Problem 9 (Woo-Lam Pi).
;; A shares kas with S; B shares kbs with S.
;; Fill in each ___k___ below. The file will not run until all blanks are filled.
;;   ___1___ : TODO 1: return B's nonce encrypted under kas
;;   ___2___ : TODO 2: send S the identity A and A's response, protected by kbs
;;   ___3___ : TODO 3: receive the server's confirmation of nb
;;   ___4___ : TODO 4: receive B's request
;;   ___5___ : TODO 5: return the nonce encrypted under kbs
;;   ___6___ : assumptions: nb is fresh; kas and kbs are safe

(defprotocol woo_lam_pi basic
  (defrole initiator
    (vars (a b name) (nb text) (kas skey))
    (trace
      (send a)
      (recv nb)
      ___1___))
  (defrole responder
    (vars (a b s name) (nb text) (kas kbs skey))
    (trace
      (recv a)
      (send nb)
      (recv (enc nb kas))
      ___2___
      ___3___))
  (defrole server
    (vars (a b s name) (nb text) (kas kbs skey))
    (trace
      ___4___
      ___5___)))

;;; GOAL A: does A authenticate B?
(defgoal woo_lam_pi
  (forall ((a b name) (nb text) (kas skey) (z strd))
    (implies
      (and (strand initiator z 3 (nb nb) (kas kas))
           (non kas))
      (exists ((z-0 strd))
        (and (strand responder z-0 2 (nb nb))
             (prec z-0 1 z 1))))))

;;; GOAL B: does B authenticate A? (Responder point of view, all 5 nodes.)
(defgoal woo_lam_pi
  (forall ((a b s name) (nb text) (kas kbs skey) (z strd))
    (implies
      (and (strand responder z 5 (a a) (nb nb) (kas kas) (kbs kbs))
           ___6___)
      (exists ((z-0 strd))
        (and (strand initiator z-0 3 (nb nb) (kas kas))
             (prec z 1 z-0 1)
             (prec z-0 2 z 2))))))

;;; QUESTIONS:
;;; 1. Goal A: read CPSA's shape. What did the adversary do with node 1?
;;; 2. Add (strand initiator z-0 3 (a a)) to Goal B's conclusion. Is it satisfied?
;;;    What would tie the initiator's a to the key kas in a real implementation?
