- Claude replies are streamed with room for 64,000 output tokens. The old limit of 16,000 includes the model's thinking, so a
  large patch could be cut off and end as `max_tokens`. Endpoints used through `anthropic-compat` are unchanged.
