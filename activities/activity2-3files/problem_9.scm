(herald "Problem 9")

;; One-way authentication using long-term symmetric keys and a server.
;; A shares kas with S; B shares kbs with S.

(defprotocol prob9 basic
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
(defskeleton prob9
  (vars (a b s name) (na nb text) (kas kbs skey))
  ;; TODO 6: Define initiator strand with appropriate binding of terms
  ;;            Note that not all given variable terms may be used
  (non-orig kas))

;; B's point of view
(defskeleton prob9
  (vars ; TODO 7: Define the variables required for binding
  ; TODO 8: Define responder strand with appropriate binding of terms
  (uniq-orig nb)
  (non-orig kas kbs))
