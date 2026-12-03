locals {
  delivery_read_actions = concat(tolist(setsubtract(toset(local.delivery_product_reads), toset(local.delivery_global_reads))), local.delivery_bucket_reads)
  delivery_read_arns    = var.github_delivery == null ? [] : var.github_delivery.read_resource_arns
  delivery_read_group_a = ["iam", "states", "scheduler", "events", "ecs"]
  delivery_read_statements = {
    for group in ["a", "b"] : group => [
      for service in distinct([for arn in local.delivery_read_arns : split(":", arn)[2]]) : {
        Effect   = "Allow"
        Action   = [for action in local.delivery_read_actions : action if split(":", action)[0] == service]
        Resource = [for arn in local.delivery_read_arns : arn if split(":", arn)[2] == service]
      } if contains(local.delivery_read_group_a, service) == (group == "a") && anytrue([for action in local.delivery_read_actions : split(":", action)[0] == service])
    ]
  }
  delivery_read_policies = { for group, statements in local.delivery_read_statements : group => statements if length(statements) > 0 }
}

resource "aws_iam_policy" "delivery_product_read" {
  for_each    = local.delivery_read_policies
  name        = "${trimsuffix(var.github_delivery.plan_role_name, "-plan")}-product-read-${each.key}"
  description = "Exact product reads of the plan and deploy identities, grouped per service; attach only to those two roles."
  policy      = jsonencode({ Version = "2012-10-17", Statement = each.value })
}

resource "aws_iam_role_policy_attachment" "delivery_product_read" {
  for_each   = { for pair in setproduct(["plan", "deploy"], keys(local.delivery_read_policies)) : "${pair[0]}-${pair[1]}" => { role = pair[0], group = pair[1] } }
  role       = aws_iam_role.delivery[each.value.role].name
  policy_arn = "arn:aws:iam::${var.account_id}:policy/${aws_iam_policy.delivery_product_read[each.value.group].name}"
}
