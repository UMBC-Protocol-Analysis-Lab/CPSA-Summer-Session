(herald "Problem 9")

;; One-way authentication using long-term symmetric keys and a server.
;; A shares kas with S; B shares kbs with S.

(defprotocol woo_lam_pi basic
  (defrole initiator
    (vars (a b name) (nb text) (kas skey))
    (trace
      (send a)
      (recv nb)
      ;; TODO 1: Return B's nonce encrypted under kas.
      ))
  (defrole responder
    (vars (a b s name) (nb text) (kas kbs skey))
    (trace
      (recv a)
      (send nb)
      (recv (enc nb kas))
      ;; TODO 2: Send S the identity A and A's encrypted response,
      ;;         all protected by kbs.
      ;; TODO 3: Receive the server's confirmation of nb.
      ))
  (defrole server
    (vars (a b s name) (nb text) (kas kbs skey))
    (trace
      ;; TODO 4: Receive B's request containing A and A's response
      ;;         encrypted under kas, protected by kbs.
      ;; TODO 5: Return the nonce encrypted under kbs.
      )))

;; A's point of view
(defskeleton woo_lam_pi
  (vars (a b name) (nb text) (kas skey))
  (defstrand initiator 3 (a a) (b b) (nb nb) (kas kas))
  (non-orig kas))

;; B's point of view
(defskeleton woo_lam_pi
  (vars (a b s name) (nb text) (kas kbs skey))
  (defstrand responder 5 (a a) (b b) (s s) (nb nb)
             (kas kas) (kbs kbs))
  (uniq-orig nb)
  (non-orig kas kbs))
