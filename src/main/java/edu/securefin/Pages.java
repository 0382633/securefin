package edu.securefin;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;

@Controller
class Pages {
    private final Accounts accounts;
    private final FinancialRecords records;
    private final Audit audit;
    private final AttemptLimits limits;

    Pages(Accounts accounts, FinancialRecords records, Audit audit, AttemptLimits limits) {
        this.accounts = accounts;
        this.records = records;
        this.audit = audit;
        this.limits = limits;
    }

    @GetMapping("/")
    String home(@AuthenticationPrincipal Security.Identity identity) {
        return "ADMIN".equals(identity.role()) ? "redirect:/admin" : "redirect:/customer";
    }

    @GetMapping("/login")
    String login(jakarta.servlet.http.HttpServletRequest request, Model model) {
        var session = request.getSession(false);
        if (session != null && Boolean.TRUE.equals(session.getAttribute("signedOut"))) {
            session.removeAttribute("signedOut");
            model.addAttribute("signedOut", true);
        }
        model.addAttribute("page", "login");
        return "portal";
    }

    @GetMapping("/register")
    String register(Model model) {
        model.addAttribute("page", "register");
        return "portal";
    }

    @PostMapping("/register")
    String register(@RequestParam String username, @RequestParam String email,
                    @RequestParam String password) {
        if (password.codePointCount(0, password.length()) < Accounts.MIN_PASSWORD_LENGTH) {
            return "redirect:/register?passwordTooShort";
        }
        if (!limits.admitRequest() || !limits.acquirePasswordSlot()) {
            return "redirect:/register?error";
        }
        try {
            boolean created = accounts.register(Accounts.normalize(username), Accounts.normalize(email), password);
            return created ? "redirect:/login?registered" : "redirect:/register?error";
        } finally {
            limits.releasePasswordSlot();
        }
    }

    @GetMapping("/customer")
    String customer(@AuthenticationPrincipal Security.Identity identity,
                    @RequestParam(defaultValue = "false") boolean edit, Model model) {
        var details = records.view(identity);
        model.addAttribute("page", "customer");
        model.addAttribute("hasRecord", details != null);
        model.addAttribute("editing", edit || details == null);
        if (details != null) {
            model.addAttribute("holder", details.holder());
            model.addAttribute("bank", details.bank());
            if (edit) {
                model.addAttribute("number", details.number());
            } else {
                model.addAttribute("maskedNumber", "•••• " + details.number().substring(details.number().length() - 4));
            }
        }
        return "portal";
    }

    @PostMapping({"/customer/create", "/customer/update"})
    String save(@AuthenticationPrincipal Security.Identity identity,
                @RequestParam String holder, @RequestParam String bank, @RequestParam String number,
                jakarta.servlet.http.HttpServletRequest request) {
        var details = new FinancialRecords.Details(holder.strip(), bank.strip(), number.strip());
        if (!details.valid()) {
            return "redirect:/customer?edit=true&invalid";
        }
        records.save(identity, details, "/customer/create".equals(request.getServletPath()));
        return "redirect:/customer?saved";
    }

    @GetMapping("/admin")
    String admin(Model model) {
        model.addAttribute("page", "admin");
        model.addAttribute("customers", accounts.customers());
        model.addAttribute("events", audit.recent());
        return "portal";
    }

    @PostMapping("/admin/customers/{id}")
    String status(@AuthenticationPrincipal Security.Identity identity, @PathVariable long id,
                  @RequestParam boolean enabled) {
        accounts.setEnabled(identity.id(), id, enabled);
        return "redirect:/admin";
    }

    @ExceptionHandler(FinancialRecords.UnreadableRecord.class)
    ModelAndView protectedRecordError() {
        var identity = (Security.Identity) org.springframework.security.core.context.SecurityContextHolder
                .getContext().getAuthentication().getPrincipal();
        audit.record(identity.id(), "RECORD_CRYPTO_FAILURE", null);
        return new ModelAndView("portal", java.util.Map.of("page", "error"), HttpStatus.INTERNAL_SERVER_ERROR);
    }
}
