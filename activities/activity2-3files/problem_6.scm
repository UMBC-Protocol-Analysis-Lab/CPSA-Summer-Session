(herald "Problem 6")

;; Fill in the missing protocol steps and skeleton details.
;; Long-term keys: kas is shared by A and S; kbs is shared by B and S.

(defprotocol otway_rees basic
  (defrole initiator
    (vars (a b s name) (m na text) (kas kab skey))
    (trace
      (send m a b (enc na m a b kas))
      ;; TODO 1: Receive the server's response containing M and the
      ;;         ticket encrypted for A.
      ))
  (defrole responder
    (vars (a b s name) (m na nb text) (kas kbs kab skey))
    (trace
      (recv m a b (enc na m a b kas))
      ;; TODO 2: Forward both encrypted nonce records to the server,
      ;;         together with M, A, and B.
      (recv m (enc na kab kas) (enc nb kab kbs))
      (send m (enc na kab kas))))
  (defrole server
    (vars (a b s name) (m na nb text) (kas kbs kab skey))
    (trace
      (recv m a b (enc na m a b kas) (enc nb m a b kbs))
      ;; TODO 3: Reply with M and the two nonce/session-key records.
      )))

;; Initiator point of view
(defskeleton otway_rees
  (vars (a b s name) (m na text) (kas kab skey))
  (defstrand initiator 2 (a a) (b b) (s s) (m m) (na na) (kas kas))
  (uniq-orig m na)
  (non-orig kas))

;; Responder point of view
(defskeleton otway_rees
  (vars (a b s name) (m na nb text) (kas kbs kab skey))
  (defstrand responder 4 (a a) (b b) (s s) (m m) (na na) (nb nb)
             (kas kas) (kbs kbs))
  (uniq-orig nb)
  (non-orig kbs))

;; Server point of view
(defskeleton otway_rees
  (vars (a b s name) (m na nb text) (kas kbs kab skey))
  (defstrand server 2 (a a) (b b) (s s) (m m) (na na) (nb nb)
             (kas kas) (kbs kbs) (kab kab))
  (uniq-orig kab)
  (non-orig kas kbs))
